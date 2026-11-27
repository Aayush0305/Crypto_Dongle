/**
  ******************************************************************************
  * @file    ctaphid.c
  * @brief   Implementation of FIDO Alliance CTAPHID / CTAP2 Authenticator.
  ******************************************************************************
  */

#include "ctaphid.h"
#include "apdu_protocol.h"
#include "uECC.h"
#include "ff.h"
#include <string.h>
#include <stdio.h>
#include "stm32h7xx_hal.h"
#include "stm32h7xx_nucleo.h"
#include "usbd_composite.h"
#include "usbd_ioreq.h"

extern USBD_HandleTypeDef hUsbDeviceFS;

extern void Generate_Random_Bytes(uint8_t *output, uint16_t len);

/* CTAPHID Buffers */
#define CTAP_MAX_BUF_SIZE          1024U

static uint8_t  s_rx_buf[CTAP_MAX_BUF_SIZE];
static uint16_t s_rx_total_len = 0;
static uint16_t s_rx_received = 0;
static uint8_t  s_rx_cmd = 0;
static uint32_t s_rx_cid = 0;
static uint8_t  s_rx_seq = 0;

static uint8_t  s_tx_buf[CTAP_MAX_BUF_SIZE];
static uint16_t s_tx_total_len = 0;
static uint16_t s_tx_sent = 0;
static uint8_t  s_tx_cmd = 0;
static uint32_t s_tx_cid = 0;
static uint8_t  s_tx_seq = 0;

static uint32_t s_allocated_cid = 0x42495631; /* "BIV1" */

/* User Presence (Button B1) State Machine */
typedef enum {
  CTAP_UP_IDLE = 0,
  CTAP_UP_WAITING_BUTTON,
} CtapUpState_t;

static CtapUpState_t s_up_state = CTAP_UP_IDLE;
static uint8_t  s_up_cmd = 0;
static uint32_t s_up_cid = 0;
static uint8_t  s_up_req_buf[CTAP_MAX_BUF_SIZE];
static uint16_t s_up_req_len = 0;
static uint32_t s_up_start_tick = 0;
static uint32_t s_up_last_keepalive_tick = 0;
static uint32_t s_up_last_led_tick = 0;
static volatile uint8_t s_b1_pressed = 0;

void CTAPHID_ButtonCallback(void)
{
  s_b1_pressed = 1;
}

void BSP_PB_Callback(Button_TypeDef Button)
{
  if (Button == BUTTON_USER)
  {
    CTAPHID_ButtonCallback();
  }
}

/* Credential storage in RAM and MicroSD */
static FidoCredential_t s_credentials[MAX_FIDO_CREDENTIALS];
static uint8_t s_cred_count = 0;
static uint32_t s_global_sign_count = 1;

static int uECC_RNG_Callback(uint8_t *dest, unsigned size)
{
  Generate_Random_Bytes(dest, (uint16_t)size);
  return 1;
}

void FIDO_LoadCredentials(void)
{
  FIL f;
  UINT br;
  f_mkdir("/FIDO");
  if (f_open(&f, "/FIDO/CREDENTIALS.DAT", FA_READ) == FR_OK)
  {
    memset(s_credentials, 0, sizeof(s_credentials));
    f_read(&f, &s_cred_count, 1, &br);
    if (s_cred_count > MAX_FIDO_CREDENTIALS) s_cred_count = MAX_FIDO_CREDENTIALS;
    if (s_cred_count > 0)
    {
      f_read(&f, s_credentials, s_cred_count * sizeof(FidoCredential_t), &br);
    }
    f_read(&f, &s_global_sign_count, 4, &br);
    f_close(&f);
    printf("[FIDO2] Loaded %d credentials from /FIDO/CREDENTIALS.DAT\r\n", s_cred_count);
  }
}

static void FIDO_SaveCredentials(void)
{
  FIL f;
  UINT bw;
  f_mkdir("/FIDO");
  if (f_open(&f, "/FIDO/CREDENTIALS.DAT", FA_CREATE_ALWAYS | FA_WRITE) == FR_OK)
  {
    f_write(&f, &s_cred_count, 1, &bw);
    if (s_cred_count > 0)
    {
      f_write(&f, s_credentials, s_cred_count * sizeof(FidoCredential_t), &bw);
    }
    f_write(&f, &s_global_sign_count, 4, &bw);
    f_sync(&f);
    f_close(&f);
    printf("[FIDO2] Saved %d credentials to /FIDO/CREDENTIALS.DAT\r\n", s_cred_count);
  }
}

uint8_t FIDO_GetCredentialCount(void)
{
  return s_cred_count;
}

FidoCredential_t *FIDO_GetCredentialSlot(uint8_t slot)
{
  if (slot < s_cred_count && s_credentials[slot].is_valid)
  {
    return &s_credentials[slot];
  }
  return NULL;
}

void FIDO_DeleteUserCredentials(const char *username)
{
  if (username == NULL || username[0] == '\0') return;
  uint8_t un_len = (uint8_t)strlen(username);
  bool changed = false;

  for (uint8_t i = 0; i < s_cred_count; i++)
  {
    if (s_credentials[i].is_valid)
    {
      /* Case-insensitive matching */
      if (s_credentials[i].user_id_len == un_len &&
          strncasecmp((const char *)s_credentials[i].user_id, username, un_len) == 0)
      {
        printf("[FIDO2] Deleting credential slot %d for user '%s'\r\n", i, username);
        memset(&s_credentials[i], 0, sizeof(FidoCredential_t));
        changed = true;
      }
    }
  }

  if (changed)
  {
    uint8_t write_idx = 0;
    for (uint8_t i = 0; i < s_cred_count; i++)
    {
      if (s_credentials[i].is_valid)
      {
        if (write_idx != i)
        {
          s_credentials[write_idx] = s_credentials[i];
          memset(&s_credentials[i], 0, sizeof(FidoCredential_t));
        }
        write_idx++;
      }
    }
    s_cred_count = write_idx;
    FIDO_SaveCredentials();
  }
}

bool FIDO_DeleteCredentialById(const uint8_t *cred_id)
{
  if (cred_id == NULL) return false;
  bool found = false;

  for (uint8_t i = 0; i < s_cred_count; i++)
  {
    if (s_credentials[i].is_valid && memcmp(s_credentials[i].cred_id, cred_id, 32) == 0)
    {
      printf("[FIDO2] Deleting credential slot %d by Credential ID\r\n", i);
      memset(&s_credentials[i], 0, sizeof(FidoCredential_t));
      found = true;
      break;
    }
  }

  if (found)
  {
    uint8_t write_idx = 0;
    for (uint8_t i = 0; i < s_cred_count; i++)
    {
      if (s_credentials[i].is_valid)
      {
        if (write_idx != i)
        {
          s_credentials[write_idx] = s_credentials[i];
          memset(&s_credentials[i], 0, sizeof(FidoCredential_t));
        }
        write_idx++;
      }
    }
    s_cred_count = write_idx;
    FIDO_SaveCredentials();
  }
  return found;
}

void FIDO_DeleteAllCredentials(void)
{
  printf("[FIDO2] Deleting ALL stored FIDO2 credentials on MicroSD card\r\n");
  memset(s_credentials, 0, sizeof(s_credentials));
  s_cred_count = 0;
  FIDO_SaveCredentials();
}

void CTAPHID_Init(void)
{
  uECC_set_rng(uECC_RNG_Callback);
  FIDO_LoadCredentials();
  printf("[FIDO2] CTAPHID Engine Initialized (secp256r1 ES256, %d creds loaded)\r\n", s_cred_count);
}

/* CBOR Mini-Encoder Helpers */
static uint16_t cbor_encode_map_header(uint8_t *buf, uint8_t count)
{
  buf[0] = 0xA0 | (count & 0x1F);
  return 1;
}

static uint16_t cbor_encode_array_header(uint8_t *buf, uint8_t count)
{
  buf[0] = 0x80 | (count & 0x1F);
  return 1;
}

static uint16_t cbor_encode_uint(uint8_t *buf, uint32_t val)
{
  if (val < 24)
  {
    buf[0] = (uint8_t)val;
    return 1;
  }
  else if (val <= 0xFF)
  {
    buf[0] = 0x18;
    buf[1] = (uint8_t)val;
    return 2;
  }
  else if (val <= 0xFFFF)
  {
    buf[0] = 0x19;
    buf[1] = (uint8_t)(val >> 8);
    buf[2] = (uint8_t)val;
    return 3;
  }
  else
  {
    buf[0] = 0x1A;
    buf[1] = (uint8_t)(val >> 24);
    buf[2] = (uint8_t)(val >> 16);
    buf[3] = (uint8_t)(val >> 8);
    buf[4] = (uint8_t)val;
    return 5;
  }
}

static uint16_t cbor_encode_nint(uint8_t *buf, int32_t val)
{
  /* -1 - val */
  uint32_t nval = (uint32_t)(-1 - val);
  if (nval < 24)
  {
    buf[0] = 0x20 | (uint8_t)nval;
    return 1;
  }
  buf[0] = 0x38;
  buf[1] = (uint8_t)nval;
  return 2;
}

static uint16_t cbor_encode_tstr(uint8_t *buf, const char *str)
{
  uint16_t len = (uint16_t)strlen(str);
  uint16_t idx = 0;
  if (len < 24)
  {
    buf[idx++] = 0x60 | (uint8_t)len;
  }
  else
  {
    buf[idx++] = 0x78;
    buf[idx++] = (uint8_t)len;
  }
  memcpy(&buf[idx], str, len);
  return idx + len;
}

static uint16_t cbor_encode_bstr(uint8_t *buf, const uint8_t *data, uint16_t len)
{
  uint16_t idx = 0;
  if (len < 24)
  {
    buf[idx++] = 0x40 | (uint8_t)len;
  }
  else if (len <= 0xFF)
  {
    buf[idx++] = 0x58;
    buf[idx++] = (uint8_t)len;
  }
  else
  {
    buf[idx++] = 0x59;
    buf[idx++] = (uint8_t)(len >> 8);
    buf[idx++] = (uint8_t)len;
  }
  memcpy(&buf[idx], data, len);
  return idx + len;
}

static uint16_t cbor_encode_bool(uint8_t *buf, bool val)
{
  buf[0] = val ? 0xF5 : 0xF4;
  return 1;
}

/* CTAP2 authenticatorGetInfo (0x04) */
static uint16_t CTAP2_HandleGetInfo(uint8_t *resp)
{
  uint16_t idx = 0;
  resp[idx++] = CTAP1_ERR_SUCCESS;

  /* CBOR map with 6 entries:
     1: versions   ["FIDO_2_0"]
     3: aaguid     16 zeros
     4: options    {"rk": true, "up": true, "uv": false, "plat": false}
     5: maxMsgSize 1024
     9: transports ["usb"]
    10: algorithms [{"type": "public-key", "alg": -7}]
  */
  idx += cbor_encode_map_header(&resp[idx], 6);

  /* 1: versions -> ["FIDO_2_0"] */
  idx += cbor_encode_uint(&resp[idx], 1);
  idx += cbor_encode_array_header(&resp[idx], 1);
  idx += cbor_encode_tstr(&resp[idx], "FIDO_2_0");

  /* 3: aaguid (16 zeros) */
  idx += cbor_encode_uint(&resp[idx], 3);
  uint8_t aaguid[16] = {0};
  idx += cbor_encode_bstr(&resp[idx], aaguid, 16);

  /* 4: options {"rk": true, "up": true, "plat": false} */
  idx += cbor_encode_uint(&resp[idx], 4);
  idx += cbor_encode_map_header(&resp[idx], 3);
  idx += cbor_encode_tstr(&resp[idx], "rk");
  idx += cbor_encode_bool(&resp[idx], true);
  idx += cbor_encode_tstr(&resp[idx], "up");
  idx += cbor_encode_bool(&resp[idx], true);
  idx += cbor_encode_tstr(&resp[idx], "plat");
  idx += cbor_encode_bool(&resp[idx], false);

  /* 5: maxMsgSize (1024) */
  idx += cbor_encode_uint(&resp[idx], 5);
  idx += cbor_encode_uint(&resp[idx], 1024);

  /* 9: transports -> ["usb"] */
  idx += cbor_encode_uint(&resp[idx], 9);
  idx += cbor_encode_array_header(&resp[idx], 1);
  idx += cbor_encode_tstr(&resp[idx], "usb");

  /* 10: algorithms -> [{"type": "public-key", "alg": -7}] */
  idx += cbor_encode_uint(&resp[idx], 10);
  idx += cbor_encode_array_header(&resp[idx], 1);
  idx += cbor_encode_map_header(&resp[idx], 2);
  idx += cbor_encode_tstr(&resp[idx], "alg");
  idx += cbor_encode_nint(&resp[idx], -7);
  idx += cbor_encode_tstr(&resp[idx], "type");
  idx += cbor_encode_tstr(&resp[idx], "public-key");

  return idx;
}

/* ========================================================================== */
/* CBOR Mini-Decoder Helpers for CTAP2 Request Parsing                        */
/* ========================================================================== */

static bool cbor_read_header(const uint8_t *buf, uint16_t len, uint16_t *pos, uint8_t *major, uint32_t *val)
{
  if (*pos >= len) return false;
  uint8_t ib = buf[(*pos)++];
  *major = ib >> 5;
  uint8_t info = ib & 0x1F;

  if (info < 24)
  {
    *val = info;
    return true;
  }
  else if (info == 24)
  {
    if (*pos >= len) return false;
    *val = buf[(*pos)++];
    return true;
  }
  else if (info == 25)
  {
    if (*pos + 2 > len) return false;
    *val = ((uint32_t)buf[*pos] << 8) | buf[*pos + 1];
    *pos += 2;
    return true;
  }
  else if (info == 26)
  {
    if (*pos + 4 > len) return false;
    *val = ((uint32_t)buf[*pos] << 24) |
           ((uint32_t)buf[*pos + 1] << 16) |
           ((uint32_t)buf[*pos + 2] << 8)  |
           buf[*pos + 3];
    *pos += 4;
    return true;
  }
  else if (info == 27)
  {
    if (*pos + 8 > len) return false;
    *val = ((uint32_t)buf[*pos + 4] << 24) |
           ((uint32_t)buf[*pos + 5] << 16) |
           ((uint32_t)buf[*pos + 6] << 8)  |
           buf[*pos + 7];
    *pos += 8;
    return true;
  }
  return false;
}

static bool cbor_skip_item(const uint8_t *buf, uint16_t len, uint16_t *pos)
{
  uint8_t major;
  uint32_t val;
  if (!cbor_read_header(buf, len, pos, &major, &val)) return false;

  switch (major)
  {
    case 0: /* unsigned int */
    case 1: /* negative int */
    case 7: /* simple / float */
      return true;

    case 2: /* byte string */
    case 3: /* text string */
      if (*pos + val > len) return false;
      *pos += (uint16_t)val;
      return true;

    case 4: /* array */
      for (uint32_t i = 0; i < val; i++)
      {
        if (!cbor_skip_item(buf, len, pos)) return false;
      }
      return true;

    case 5: /* map */
      for (uint32_t i = 0; i < val * 2; i++)
      {
        if (!cbor_skip_item(buf, len, pos)) return false;
      }
      return true;

    case 6: /* tag */
      return cbor_skip_item(buf, len, pos);

    default:
      return false;
  }
}

static bool cbor_find_map_uint_key(const uint8_t *buf, uint16_t len, uint16_t map_start, uint32_t target_key, uint16_t *val_pos)
{
  uint16_t pos = map_start;
  uint8_t major;
  uint32_t num_pairs;
  if (!cbor_read_header(buf, len, &pos, &major, &num_pairs) || major != 5) return false;

  for (uint32_t i = 0; i < num_pairs; i++)
  {
    uint16_t k_start = pos;
    uint8_t k_maj;
    uint32_t k_val;
    if (!cbor_read_header(buf, len, &pos, &k_maj, &k_val)) return false;

    if (k_maj == 0 && k_val == target_key)
    {
      *val_pos = pos;
      return true;
    }

    pos = k_start;
    if (!cbor_skip_item(buf, len, &pos)) return false; /* skip key */
    if (!cbor_skip_item(buf, len, &pos)) return false; /* skip val */
  }
  return false;
}

static bool cbor_find_map_tstr_key(const uint8_t *buf, uint16_t len, uint16_t map_start, const char *target_key, uint16_t *val_pos)
{
  uint16_t pos = map_start;
  uint8_t major;
  uint32_t num_pairs;
  if (!cbor_read_header(buf, len, &pos, &major, &num_pairs) || major != 5) return false;

  uint16_t tk_len = (uint16_t)strlen(target_key);
  for (uint32_t i = 0; i < num_pairs; i++)
  {
    uint16_t k_start = pos;
    uint8_t k_maj;
    uint32_t k_val;
    if (!cbor_read_header(buf, len, &pos, &k_maj, &k_val)) return false;

    if (k_maj == 3 && k_val == tk_len && (pos + tk_len <= len) && memcmp(&buf[pos], target_key, tk_len) == 0)
    {
      pos += tk_len;
      *val_pos = pos;
      return true;
    }

    pos = k_start;
    if (!cbor_skip_item(buf, len, &pos)) return false; /* skip key */
    if (!cbor_skip_item(buf, len, &pos)) return false; /* skip val */
  }
  return false;
}

static bool cbor_get_bstr(const uint8_t *buf, uint16_t len, uint16_t pos, const uint8_t **out_data, uint16_t *out_len)
{
  uint8_t major;
  uint32_t b_len;
  if (!cbor_read_header(buf, len, &pos, &major, &b_len) || major != 2) return false;
  if (pos + b_len > len) return false;
  *out_data = &buf[pos];
  *out_len = (uint16_t)b_len;
  return true;
}

static bool cbor_get_tstr(const uint8_t *buf, uint16_t len, uint16_t pos, char *out_str, uint16_t max_out)
{
  uint8_t major;
  uint32_t s_len;
  if (!cbor_read_header(buf, len, &pos, &major, &s_len) || major != 3) return false;
  if (pos + s_len > len || s_len >= max_out) return false;
  memcpy(out_str, &buf[pos], s_len);
  out_str[s_len] = '\0';
  return true;
}

static int raw_sig_to_der(const uint8_t *raw_sig, uint8_t *der_sig)
{
  const uint8_t *r = raw_sig;
  const uint8_t *s = raw_sig + 32;

  int r_offset = 0;
  while (r_offset < 31 && r[r_offset] == 0) r_offset++;
  int r_len = 32 - r_offset;
  int r_pad = (r[r_offset] & 0x80) ? 1 : 0;

  int s_offset = 0;
  while (s_offset < 31 && s[s_offset] == 0) s_offset++;
  int s_len = 32 - s_offset;
  int s_pad = (s[s_offset] & 0x80) ? 1 : 0;

  int seq_len = 2 + (r_len + r_pad) + 2 + (s_len + s_pad);
  int idx = 0;

  der_sig[idx++] = 0x30; /* SEQUENCE */
  der_sig[idx++] = (uint8_t)seq_len;

  /* Integer r */
  der_sig[idx++] = 0x02;
  der_sig[idx++] = (uint8_t)(r_len + r_pad);
  if (r_pad) der_sig[idx++] = 0x00;
  memcpy(&der_sig[idx], &r[r_offset], r_len);
  idx += r_len;

  /* Integer s */
  der_sig[idx++] = 0x02;
  der_sig[idx++] = (uint8_t)(s_len + s_pad);
  if (s_pad) der_sig[idx++] = 0x00;
  memcpy(&der_sig[idx], &s[s_offset], s_len);
  idx += s_len;

  return idx;
}

/* Match credential helper against incoming CTAP2 request (allowList or rpId) */
static FidoCredential_t *CTAP2_FindMatchingCredential(const uint8_t *req, uint16_t req_len, char *out_rp_id, uint16_t max_rp_len, bool *out_allow_list_present)
{
  if (out_allow_list_present) *out_allow_list_present = false;
  if (out_rp_id && max_rp_len > 0)
  {
    strncpy(out_rp_id, "localhost", max_rp_len - 1);
    out_rp_id[max_rp_len - 1] = '\0';
    uint16_t rpid_pos;
    if (cbor_find_map_uint_key(req, req_len, 0, 1, &rpid_pos))
    {
      cbor_get_tstr(req, req_len, rpid_pos, out_rp_id, max_rp_len);
    }
  }

  FidoCredential_t *cred = NULL;
  uint16_t allow_pos;

  /* Key 3: allowList (array of PublicKeyCredentialDescriptor) */
  if (cbor_find_map_uint_key(req, req_len, 0, 3, &allow_pos))
  {
    uint8_t arr_major;
    uint32_t arr_count;
    uint16_t apos = allow_pos;
    if (cbor_read_header(req, req_len, &apos, &arr_major, &arr_count) && arr_major == 4 && arr_count > 0)
    {
      if (out_allow_list_present) *out_allow_list_present = true;
      for (uint32_t i = 0; i < arr_count; i++)
      {
        uint16_t desc_start = apos;
        uint16_t desc_id_pos;
        if (cbor_find_map_tstr_key(req, req_len, desc_start, "id", &desc_id_pos))
        {
          const uint8_t *desc_id = NULL;
          uint16_t desc_id_len = 0;
          if (cbor_get_bstr(req, req_len, desc_id_pos, &desc_id, &desc_id_len))
          {
            for (uint8_t j = 0; j < s_cred_count; j++)
            {
              if (s_credentials[j].is_valid && desc_id_len == 32 &&
                  memcmp(s_credentials[j].cred_id, desc_id, 32) == 0)
              {
                cred = &s_credentials[j];
                break;
              }
            }
          }
        }
        if (cred) break;
        if (!cbor_skip_item(req, req_len, &apos)) break;
      }
      return cred; /* If allowList was present and non-empty, match must satisfy allowList */
    }
  }

  /* If allowList was not present or empty (discoverable / resident key flow), match by rp_id */
  if (out_rp_id)
  {
    for (uint8_t i = 0; i < s_cred_count; i++)
    {
      if (s_credentials[i].is_valid && strcmp(s_credentials[i].rp_id, out_rp_id) == 0)
      {
        cred = &s_credentials[i];
        break;
      }
    }
  }

  return cred;
}

/* CTAP2 authenticatorMakeCredential (0x01) */
static uint16_t CTAP2_HandleMakeCredential(const uint8_t *req, uint16_t req_len, uint8_t *resp)
{
  /* Key 1: clientDataHash (32-byte byte string) */
  uint16_t cdh_pos;
  const uint8_t *cd_hash = NULL;
  uint16_t cd_hash_len = 0;
  if (!cbor_find_map_uint_key(req, req_len, 0, 1, &cdh_pos) ||
      !cbor_get_bstr(req, req_len, cdh_pos, &cd_hash, &cd_hash_len) ||
      cd_hash_len != 32)
  {
    resp[0] = CTAP1_ERR_INVALID_PARAMETER;
    return 1;
  }

  /* Key 2: rp (map containing 'id' text string) */
  char rp_id[64] = "localhost";
  uint16_t rp_pos;
  if (cbor_find_map_uint_key(req, req_len, 0, 2, &rp_pos))
  {
    uint16_t rpid_pos;
    if (cbor_find_map_tstr_key(req, req_len, rp_pos, "id", &rpid_pos))
    {
      cbor_get_tstr(req, req_len, rpid_pos, rp_id, sizeof(rp_id));
    }
  }

  /* Key 3: user entity (optional id, name) */
  uint8_t user_id[32] = {0};
  uint8_t user_id_len = 0;
  uint16_t user_pos;
  if (cbor_find_map_uint_key(req, req_len, 0, 3, &user_pos))
  {
    uint16_t uid_pos;
    if (cbor_find_map_tstr_key(req, req_len, user_pos, "id", &uid_pos))
    {
      const uint8_t *uid_data;
      uint16_t uid_len;
      if (cbor_get_bstr(req, req_len, uid_pos, &uid_data, &uid_len))
      {
        user_id_len = (uid_len > 32) ? 32 : (uint8_t)uid_len;
        memcpy(user_id, uid_data, user_id_len);
      }
      else
      {
        char uid_str[33];
        if (cbor_get_tstr(req, req_len, uid_pos, uid_str, sizeof(uid_str)))
        {
          user_id_len = (uint8_t)strlen(uid_str);
          memcpy(user_id, uid_str, user_id_len);
        }
      }
    }
  }

  /* Allocate or reuse credential slot */
  FidoCredential_t *cred = NULL;
  for (uint8_t i = 0; i < s_cred_count; i++)
  {
    if (s_credentials[i].is_valid && strcmp(s_credentials[i].rp_id, rp_id) == 0)
    {
      if (user_id_len > 0 && s_credentials[i].user_id_len == user_id_len)
      {
        if (memcmp(s_credentials[i].user_id, user_id, user_id_len) == 0)
        {
          cred = &s_credentials[i];
          break;
        }
      }
      else if (user_id_len == 0 && s_credentials[i].user_id_len == 0)
      {
        cred = &s_credentials[i];
        break;
      }
    }
  }

  if (!cred)
  {
    if (s_cred_count < MAX_FIDO_CREDENTIALS)
    {
      cred = &s_credentials[s_cred_count++];
    }
    else
    {
      cred = &s_credentials[0]; /* Replace oldest */
    }
  }

  cred->is_valid = 1;
  strncpy(cred->rp_id, rp_id, sizeof(cred->rp_id) - 1);
  cred->rp_id[sizeof(cred->rp_id) - 1] = '\0';
  cred->user_id_len = user_id_len;
  memcpy(cred->user_id, user_id, user_id_len);
  Generate_Random_Bytes(cred->cred_id, 32);
  uECC_make_key(cred->pub_key, cred->priv_key, uECC_secp256r1());
  cred->sign_count = ++s_global_sign_count;

  FIDO_SaveCredentials();

  /* Build authData */
  uint8_t auth_data[256];
  uint16_t ad_idx = 0;

  /* 1. rpIdHash (32B) */
  Compute_SHA256((const uint8_t *)rp_id, (uint16_t)strlen(rp_id), &auth_data[ad_idx]);
  ad_idx += 32;

  /* 2. Flags: User Present (0x01) | Attested Credential Data (0x40) = 0x41 */
  auth_data[ad_idx++] = 0x41;

  /* 3. SignCount (4B big-endian) */
  auth_data[ad_idx++] = (uint8_t)(cred->sign_count >> 24);
  auth_data[ad_idx++] = (uint8_t)(cred->sign_count >> 16);
  auth_data[ad_idx++] = (uint8_t)(cred->sign_count >> 8);
  auth_data[ad_idx++] = (uint8_t)(cred->sign_count);

  /* 4. AAGUID (16B zeros) */
  memset(&auth_data[ad_idx], 0, 16);
  ad_idx += 16;

  /* 5. Credential ID Length (2B) = 32 */
  auth_data[ad_idx++] = 0x00;
  auth_data[ad_idx++] = 32;

  /* 6. Credential ID (32B) */
  memcpy(&auth_data[ad_idx], cred->cred_id, 32);
  ad_idx += 32;

  /* 7. Credential Public Key (COSE Key - map of 5 elements)
        {1: 2, 3: -7, -1: 1, -2: X, -3: Y} */
  ad_idx += cbor_encode_map_header(&auth_data[ad_idx], 5);
  ad_idx += cbor_encode_uint(&auth_data[ad_idx], 1);
  ad_idx += cbor_encode_uint(&auth_data[ad_idx], 2); /* kty: EC2 */
  ad_idx += cbor_encode_uint(&auth_data[ad_idx], 3);
  ad_idx += cbor_encode_nint(&auth_data[ad_idx], -7); /* alg: ES256 */
  ad_idx += cbor_encode_nint(&auth_data[ad_idx], -1);
  ad_idx += cbor_encode_uint(&auth_data[ad_idx], 1); /* crv: P-256 */
  ad_idx += cbor_encode_nint(&auth_data[ad_idx], -2);
  ad_idx += cbor_encode_bstr(&auth_data[ad_idx], cred->pub_key, 32); /* X */
  ad_idx += cbor_encode_nint(&auth_data[ad_idx], -3);
  ad_idx += cbor_encode_bstr(&auth_data[ad_idx], cred->pub_key + 32, 32); /* Y */

  /* Compute signature over authData || clientDataHash */
  uint8_t to_sign[300];
  memcpy(to_sign, auth_data, ad_idx);
  memcpy(to_sign + ad_idx, cd_hash, 32);

  uint8_t sig_hash[32];
  Compute_SHA256(to_sign, ad_idx + 32, sig_hash);

  uint8_t raw_sig[64];
  uECC_sign(cred->priv_key, sig_hash, 32, raw_sig, uECC_secp256r1());

  uint8_t der_sig[74];
  int der_len = raw_sig_to_der(raw_sig, der_sig);

  /* Build CBOR Response: Map of 3 items (fmt, authData, attStmt) */
  uint16_t r_idx = 0;
  resp[r_idx++] = CTAP1_ERR_SUCCESS;
  r_idx += cbor_encode_map_header(&resp[r_idx], 3);

  /* 1: fmt = "packed" */
  r_idx += cbor_encode_uint(&resp[r_idx], 1);
  r_idx += cbor_encode_tstr(&resp[r_idx], "packed");

  /* 2: authData */
  r_idx += cbor_encode_uint(&resp[r_idx], 2);
  r_idx += cbor_encode_bstr(&resp[r_idx], auth_data, ad_idx);

  /* 3: attStmt: {"alg": -7, "sig": der_sig} */
  r_idx += cbor_encode_uint(&resp[r_idx], 3);
  r_idx += cbor_encode_map_header(&resp[r_idx], 2);
  r_idx += cbor_encode_tstr(&resp[r_idx], "alg");
  r_idx += cbor_encode_nint(&resp[r_idx], -7);
  r_idx += cbor_encode_tstr(&resp[r_idx], "sig");
  r_idx += cbor_encode_bstr(&resp[r_idx], der_sig, (uint16_t)der_len);

  printf("[FIDO2] Credential created for RP '%s', User ID Len: %d\r\n", rp_id, user_id_len);
  return r_idx;
}

/* CTAP2 authenticatorGetAssertion (0x02) */
static uint16_t CTAP2_HandleGetAssertion(const uint8_t *req, uint16_t req_len, uint8_t *resp)
{
  char rp_id[64] = "localhost";
  bool allow_present = false;
  FidoCredential_t *cred = CTAP2_FindMatchingCredential(req, req_len, rp_id, sizeof(rp_id), &allow_present);

  if (!cred)
  {
    resp[0] = CTAP2_ERR_NO_CREDENTIALS;
    return 1;
  }

  /* Key 2: clientDataHash (32-byte byte string) */
  uint16_t cdh_pos;
  const uint8_t *cd_hash = NULL;
  uint16_t cd_hash_len = 0;
  if (!cbor_find_map_uint_key(req, req_len, 0, 2, &cdh_pos) ||
      !cbor_get_bstr(req, req_len, cdh_pos, &cd_hash, &cd_hash_len) ||
      cd_hash_len != 32)
  {
    resp[0] = CTAP1_ERR_INVALID_PARAMETER;
    return 1;
  }

  cred->sign_count = ++s_global_sign_count;
  FIDO_SaveCredentials();

  /* Build authData (37 bytes: rpIdHash[32] + flags[1: UP=1] + signCount[4]) */
  uint8_t auth_data[37];
  Compute_SHA256((const uint8_t *)rp_id, (uint16_t)strlen(rp_id), &auth_data[0]);
  auth_data[32] = 0x01; /* Flags: UP (User Present) */
  auth_data[33] = (uint8_t)(cred->sign_count >> 24);
  auth_data[34] = (uint8_t)(cred->sign_count >> 16);
  auth_data[35] = (uint8_t)(cred->sign_count >> 8);
  auth_data[36] = (uint8_t)(cred->sign_count);

  /* Sign over authData || clientDataHash */
  uint8_t to_sign[37 + 32];
  memcpy(to_sign, auth_data, 37);
  memcpy(to_sign + 37, cd_hash, 32);

  uint8_t sig_hash[32];
  Compute_SHA256(to_sign, 37 + 32, sig_hash);

  uint8_t raw_sig[64];
  uECC_sign(cred->priv_key, sig_hash, 32, raw_sig, uECC_secp256r1());

  uint8_t der_sig[74];
  int der_len = raw_sig_to_der(raw_sig, der_sig);

  /* Response: CBOR Map of 3 items (credential, authData, signature)
     or 4 items if discoverable and cred has user_id */
  bool include_user = (!allow_present && cred->user_id_len > 0);
  uint16_t r_idx = 0;
  resp[r_idx++] = CTAP1_ERR_SUCCESS;
  r_idx += cbor_encode_map_header(&resp[r_idx], include_user ? 4 : 3);

  /* 1: credential {"id": credId, "type": "public-key"} */
  r_idx += cbor_encode_uint(&resp[r_idx], 1);
  r_idx += cbor_encode_map_header(&resp[r_idx], 2);
  r_idx += cbor_encode_tstr(&resp[r_idx], "id");
  r_idx += cbor_encode_bstr(&resp[r_idx], cred->cred_id, 32);
  r_idx += cbor_encode_tstr(&resp[r_idx], "type");
  r_idx += cbor_encode_tstr(&resp[r_idx], "public-key");

  /* 2: authData */
  r_idx += cbor_encode_uint(&resp[r_idx], 2);
  r_idx += cbor_encode_bstr(&resp[r_idx], auth_data, 37);

  /* 3: signature */
  r_idx += cbor_encode_uint(&resp[r_idx], 3);
  r_idx += cbor_encode_bstr(&resp[r_idx], der_sig, (uint16_t)der_len);

  /* 4: user (if discoverable) */
  if (include_user)
  {
    r_idx += cbor_encode_uint(&resp[r_idx], 4);
    r_idx += cbor_encode_map_header(&resp[r_idx], 1);
    r_idx += cbor_encode_tstr(&resp[r_idx], "id");
    r_idx += cbor_encode_bstr(&resp[r_idx], cred->user_id, cred->user_id_len);
  }

  printf("[FIDO2] Assertion generated for RP '%s', Count: %lu\r\n", rp_id, (unsigned long)cred->sign_count);
  return r_idx;
}

/* Dispatch complete CTAPHID command payload */
static void CTAPHID_ExecuteCommand(uint32_t cid, uint8_t cmd, const uint8_t *payload, uint16_t len)
{
  s_tx_cid = cid;
  s_tx_cmd = cmd;
  s_tx_sent = 0;
  s_tx_seq = 0;

  switch (cmd)
  {
    case CTAPHID_CMD_INIT:
      if (len < 8)
      {
        s_tx_buf[0] = CTAP1_ERR_INVALID_LENGTH;
        s_tx_total_len = 1;
        s_tx_cmd = CTAPHID_CMD_ERROR;
        return;
      }
      /* Response: 17 bytes (nonce[8] + cid[4] + ver[1] + major[1] + minor[1] + build[1] + caps[1]) */
      memcpy(&s_tx_buf[0], payload, 8);               /* Echo nonce */
      s_tx_buf[8]  = (uint8_t)(s_allocated_cid >> 24);
      s_tx_buf[9]  = (uint8_t)(s_allocated_cid >> 16);
      s_tx_buf[10] = (uint8_t)(s_allocated_cid >> 8);
      s_tx_buf[11] = (uint8_t)(s_allocated_cid);
      s_tx_buf[12] = 0x02;                           /* Protocol Version: 2 */
      s_tx_buf[13] = 0x01;                           /* Major Version: 1 */
      s_tx_buf[14] = 0x00;                           /* Minor Version: 0 */
      s_tx_buf[15] = 0x00;                           /* Build Version: 0 */
      s_tx_buf[16] = CTAPHID_CAPFLAG_CBOR;           /* Capabilities: CBOR */
      s_tx_total_len = 17;
      printf("[FIDO2] CTAPHID_INIT -> Assigned CID 0x%08lX\r\n", (unsigned long)s_allocated_cid);
      break;

    case CTAPHID_CMD_PING:
      memcpy(s_tx_buf, payload, len);
      s_tx_total_len = len;
      break;

    case CTAPHID_CMD_WINK:
      BSP_LED_On(LED_YELLOW);
      HAL_Delay(30);
      BSP_LED_Off(LED_YELLOW);
      s_tx_total_len = 0;
      break;

    case CTAPHID_CMD_CANCEL:
      if (s_up_state == CTAP_UP_WAITING_BUTTON)
      {
        s_up_state = CTAP_UP_IDLE;
        BSP_LED_Off(LED_YELLOW);
        BSP_LED_Off(LED_GREEN);
        BSP_LED_Off(LED_RED);
        printf("[FIDO2] CTAP operation CANCELLED by host.\r\n");
      }
      s_tx_total_len = 0;
      break;

    case CTAPHID_CMD_CBOR:
      if (len < 1)
      {
        s_tx_buf[0] = CTAP1_ERR_INVALID_LENGTH;
        s_tx_total_len = 1;
        s_tx_cmd = CTAPHID_CMD_ERROR;
        return;
      }
      uint8_t ctap2_cmd = payload[0];
      const uint8_t *cbor_in = payload + 1;
      uint16_t cbor_in_len = len - 1;

      if (ctap2_cmd == CTAP2_CMD_GET_INFO)
      {
        s_tx_total_len = CTAP2_HandleGetInfo(s_tx_buf);
      }
      else if (ctap2_cmd == CTAP2_CMD_GET_ASSERTION)
      {
        char rp_id_check[64] = "localhost";
        bool allow_present = false;
        FidoCredential_t *matching_cred = CTAP2_FindMatchingCredential(cbor_in, cbor_in_len, rp_id_check, sizeof(rp_id_check), &allow_present);
        if (!matching_cred)
        {
          s_tx_buf[0] = CTAP2_ERR_NO_CREDENTIALS;
          s_tx_total_len = 1;
          printf("[FIDO2] GET_ASSERTION: No credential found for RP '%s' (allowList %s), returning NO_CREDENTIALS\r\n",
                 rp_id_check, allow_present ? "present" : "absent");
        }
        else
        {
          /* Enter User Presence Wait state for Push Button B1 */
          s_up_state = CTAP_UP_WAITING_BUTTON;
          s_up_cmd = ctap2_cmd;
          s_up_cid = cid;
          s_up_req_len = cbor_in_len;
          if (s_up_req_len > sizeof(s_up_req_buf)) s_up_req_len = sizeof(s_up_req_buf);
          memcpy(s_up_req_buf, cbor_in, s_up_req_len);
          s_up_start_tick = HAL_GetTick();
          s_up_last_keepalive_tick = HAL_GetTick();
          s_up_last_led_tick = HAL_GetTick();
          s_b1_pressed = 0;

          BSP_LED_On(LED_YELLOW);
          BSP_LED_Off(LED_GREEN);

          /* Send first KEEPALIVE packet with STATUS_UPNEEDED (0x02) */
          s_tx_cid = cid;
          s_tx_cmd = CTAPHID_CMD_KEEPALIVE;
          s_tx_buf[0] = CTAPHID_STATUS_UPNEEDED;
          s_tx_total_len = 1;
          printf("[FIDO2] Awaiting User Presence for RP '%s' (Press Button B1 on Nucleo board)...\r\n", rp_id_check);
        }
      }
      else if (ctap2_cmd == CTAP2_CMD_MAKE_CREDENTIAL)
      {
        /* Enter User Presence Wait state for Push Button B1 */
        s_up_state = CTAP_UP_WAITING_BUTTON;
        s_up_cmd = ctap2_cmd;
        s_up_cid = cid;
        s_up_req_len = cbor_in_len;
        if (s_up_req_len > sizeof(s_up_req_buf)) s_up_req_len = sizeof(s_up_req_buf);
        memcpy(s_up_req_buf, cbor_in, s_up_req_len);
        s_up_start_tick = HAL_GetTick();
        s_up_last_keepalive_tick = HAL_GetTick();
        s_up_last_led_tick = HAL_GetTick();
        s_b1_pressed = 0;

        BSP_LED_On(LED_YELLOW);
        BSP_LED_Off(LED_GREEN);

        /* Send first KEEPALIVE packet with STATUS_UPNEEDED (0x02) */
        s_tx_cid = cid;
        s_tx_cmd = CTAPHID_CMD_KEEPALIVE;
        s_tx_buf[0] = CTAPHID_STATUS_UPNEEDED;
        s_tx_total_len = 1;
        printf("[FIDO2] Awaiting User Presence (Press Button B1 on Nucleo board, MAKE_CREDENTIAL)...\r\n");
      }
      else if (ctap2_cmd == CTAP2_CMD_RESET)
      {
        s_cred_count = 0;
        FIDO_SaveCredentials();
        s_tx_buf[0] = CTAP1_ERR_SUCCESS;
        s_tx_total_len = 1;
      }
      else
      {
        s_tx_buf[0] = CTAP1_ERR_INVALID_COMMAND;
        s_tx_total_len = 1;
      }
      break;

    default:
      s_tx_buf[0] = CTAP1_ERR_INVALID_COMMAND;
      s_tx_total_len = 1;
      s_tx_cmd = CTAPHID_CMD_ERROR;
      break;
  }
}

/* Process incoming 64-byte HID OUT report */
void CTAPHID_ProcessPacket(const uint8_t *in_packet, uint8_t *out_packet, uint16_t *out_len)
{
  uint32_t cid = ((uint32_t)in_packet[0] << 24) |
                 ((uint32_t)in_packet[1] << 16) |
                 ((uint32_t)in_packet[2] << 8)  |
                 ((uint32_t)in_packet[3]);

  if (in_packet[4] & 0x80)
  {
    /* INIT Packet */
    s_rx_cid = cid;
    s_rx_cmd = in_packet[4];
    s_rx_total_len = ((uint16_t)in_packet[5] << 8) | in_packet[6];
    s_rx_received = 0;
    s_rx_seq = 0;

    uint16_t chunk = (s_rx_total_len > 57) ? 57 : s_rx_total_len;
    if (chunk > sizeof(s_rx_buf)) chunk = sizeof(s_rx_buf);
    memcpy(s_rx_buf, &in_packet[7], chunk);
    s_rx_received += chunk;
  }
  else
  {
    /* Continuation Packet */
    if (cid != s_rx_cid) return;
    uint8_t seq = in_packet[4];
    if (seq != s_rx_seq++) return;

    uint16_t remaining = s_rx_total_len - s_rx_received;
    uint16_t chunk = (remaining > 59) ? 59 : remaining;
    if (s_rx_received + chunk <= sizeof(s_rx_buf))
    {
      memcpy(&s_rx_buf[s_rx_received], &in_packet[5], chunk);
      s_rx_received += chunk;
    }
  }

  if (s_rx_received >= s_rx_total_len)
  {
    /* Full message received -> execute */
    CTAPHID_ExecuteCommand(s_rx_cid, s_rx_cmd, s_rx_buf, s_rx_total_len);

    /* Generate first response packet immediately */
    if (out_packet && out_len)
    {
      CTAPHID_GetNextResponsePacket(out_packet);
      *out_len = CTAPHID_REPORT_SIZE;
    }
  }
  else
  {
    if (out_len) *out_len = 0;
  }
}

bool CTAPHID_HasPendingResponse(void)
{
  return (s_tx_sent < s_tx_total_len);
}

void CTAPHID_GetNextResponsePacket(uint8_t *out_packet)
{
  memset(out_packet, 0, CTAPHID_REPORT_SIZE);

  /* Channel ID (4 bytes) */
  out_packet[0] = (uint8_t)(s_tx_cid >> 24);
  out_packet[1] = (uint8_t)(s_tx_cid >> 16);
  out_packet[2] = (uint8_t)(s_tx_cid >> 8);
  out_packet[3] = (uint8_t)(s_tx_cid);

  if (s_tx_sent == 0)
  {
    /* Response INIT Packet */
    out_packet[4] = s_tx_cmd;
    out_packet[5] = (uint8_t)(s_tx_total_len >> 8);
    out_packet[6] = (uint8_t)(s_tx_total_len);

    uint16_t chunk = (s_tx_total_len > 57) ? 57 : s_tx_total_len;
    memcpy(&out_packet[7], &s_tx_buf[0], chunk);
    s_tx_sent += chunk;
    s_tx_seq = 0;
  }
  else
  {
    /* Response Continuation Packet */
    out_packet[4] = s_tx_seq++;
    uint16_t remaining = s_tx_total_len - s_tx_sent;
    uint16_t chunk = (remaining > 59) ? 59 : remaining;
    memcpy(&out_packet[5], &s_tx_buf[s_tx_sent], chunk);
    s_tx_sent += chunk;
  }
}

/**
  * @brief  Background task running in main loop to handle FIDO2 User Presence
  *         (Push Button B1 press), LED blinking, and keepalive heartbeat.
  */
void CTAPHID_Task(void)
{
  if (s_up_state != CTAP_UP_WAITING_BUTTON) return;

  uint32_t now = HAL_GetTick();

  /* 1. Rapidly blink Yellow LED (toggle every 100ms) */
  if (now - s_up_last_led_tick >= 100)
  {
    s_up_last_led_tick = now;
    BSP_LED_Toggle(LED_YELLOW);
  }

  /* 2. Send Keepalive packet to USB HID IN endpoint every 100ms */
  if (now - s_up_last_keepalive_tick >= 100)
  {
    s_up_last_keepalive_tick = now;
    USBD_Composite_HandleTypeDef *h = (USBD_Composite_HandleTypeDef *)hUsbDeviceFS.pClassData;
    if (h && !h->hid_tx_busy)
    {
      uint8_t kp[CTAPHID_REPORT_SIZE] = {0};
      kp[0] = (uint8_t)(s_up_cid >> 24);
      kp[1] = (uint8_t)(s_up_cid >> 16);
      kp[2] = (uint8_t)(s_up_cid >> 8);
      kp[3] = (uint8_t)(s_up_cid);
      kp[4] = CTAPHID_CMD_KEEPALIVE;
      kp[5] = 0x00;
      kp[6] = 0x01;
      kp[7] = CTAPHID_STATUS_UPNEEDED;

      memcpy(h->hid_tx, kp, CTAPHID_REPORT_SIZE);
      h->hid_tx_busy = 1;
      USBD_LL_Transmit(&hUsbDeviceFS, HID_FIDO_IN_EP, h->hid_tx, HID_FIDO_REPORT_SIZE);
    }
  }

  /* 3. Check for User Push Button B1 Press */
  bool pressed = (s_b1_pressed != 0) || (BSP_PB_GetState(BUTTON_USER) == 1);
  if (pressed)
  {
    s_b1_pressed = 0;
    s_up_state = CTAP_UP_IDLE;

    BSP_LED_Off(LED_YELLOW);
    BSP_LED_On(LED_GREEN);
    printf("[FIDO2] >>> Button B1 Pressed! User Presence Confirmed. <<<\r\n");

    /* Execute the pending FIDO2 command */
    s_tx_cid = s_up_cid;
    s_tx_cmd = CTAPHID_CMD_CBOR;
    s_tx_sent = 0;
    s_tx_seq = 0;

    if (s_up_cmd == CTAP2_CMD_MAKE_CREDENTIAL)
    {
      s_tx_total_len = CTAP2_HandleMakeCredential(s_up_req_buf, s_up_req_len, s_tx_buf);
    }
    else if (s_up_cmd == CTAP2_CMD_GET_ASSERTION)
    {
      s_tx_total_len = CTAP2_HandleGetAssertion(s_up_req_buf, s_up_req_len, s_tx_buf);
    }
    else
    {
      s_tx_buf[0] = CTAP1_ERR_INVALID_COMMAND;
      s_tx_total_len = 1;
    }

    /* Wait briefly for any in-flight keepalive packet to finish */
    USBD_Composite_HandleTypeDef *h = (USBD_Composite_HandleTypeDef *)hUsbDeviceFS.pClassData;
    if (h)
    {
      uint32_t wait_start = HAL_GetTick();
      while (h->hid_tx_busy && (HAL_GetTick() - wait_start < 60))
      {
      }
      CTAPHID_GetNextResponsePacket(h->hid_tx);
      h->hid_tx_busy = 1;
      USBD_LL_Transmit(&hUsbDeviceFS, HID_FIDO_IN_EP, h->hid_tx, HID_FIDO_REPORT_SIZE);
    }
    return;
  }

  /* 4. Check for Timeout (25 seconds) */
  if (now - s_up_start_tick >= 25000)
  {
    s_up_state = CTAP_UP_IDLE;
    BSP_LED_Off(LED_YELLOW);
    BSP_LED_On(LED_RED);
    printf("[FIDO2] >>> User Presence Timeout: Button B1 was NOT pressed within 25s. <<<\r\n");

    s_tx_cid = s_up_cid;
    s_tx_cmd = CTAPHID_CMD_CBOR;
    s_tx_buf[0] = CTAP2_ERR_USER_ACTION_TIMEOUT;
    s_tx_total_len = 1;
    s_tx_sent = 0;
    s_tx_seq = 0;

    USBD_Composite_HandleTypeDef *h = (USBD_Composite_HandleTypeDef *)hUsbDeviceFS.pClassData;
    if (h)
    {
      uint32_t wait_start = HAL_GetTick();
      while (h->hid_tx_busy && (HAL_GetTick() - wait_start < 60))
      {
      }
      CTAPHID_GetNextResponsePacket(h->hid_tx);
      h->hid_tx_busy = 1;
      USBD_LL_Transmit(&hUsbDeviceFS, HID_FIDO_IN_EP, h->hid_tx, HID_FIDO_REPORT_SIZE);
    }
    return;
  }
}

