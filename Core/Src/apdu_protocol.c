/**
  ******************************************************************************
  * @file           : apdu_protocol.c
  * @brief          : PKCS#11 / APDU protocol implementation and key manager.
  ******************************************************************************
  */

/* Includes ------------------------------------------------------------------*/
#include "apdu_protocol.h"
#include "ctaphid.h"
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* Private Defines -----------------------------------------------------------*/
#define KEY_PATH_MAX_LEN            64
#define PIV_PIN_BLOCK_LEN           8     /* SP 800-73-4: PINs are padded to 8 bytes with 0xFF */

/* Aligned double buffers for AXI SRAM CRYP DMA / polling operation */
__attribute__((aligned(32))) static uint8_t s_crypto_in_buf[2048];
__attribute__((aligned(32))) static uint8_t s_crypto_out_buf[2048];
__attribute__((aligned(32))) static uint8_t s_key_buf[32];
__attribute__((aligned(32))) static uint8_t s_iv_buf[16];

/* Implementation of Random Generator -----------------------------------------*/
void Generate_Random_Bytes(uint8_t *output, uint16_t len)
{
  uint32_t uid0 = *(uint32_t *)0x1FF1E800;
  uint32_t uid1 = *(uint32_t *)0x1FF1E804;
  uint32_t uid2 = *(uint32_t *)0x1FF1E808;
  uint32_t tick = HAL_GetTick();
  uint32_t systick_val = SysTick->VAL;

  static uint32_t state = 0xA5A5A5A5;
  state ^= (uid0 ^ uid1 ^ uid2 ^ tick ^ systick_val);

  for (uint16_t i = 0; i < len; i++)
  {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    output[i] = (uint8_t)(state & 0xFF);
    state += (uint32_t)output[i] + (SysTick->VAL & 0xFF);
  }
}

/* Multi-User State Variables ------------------------------------------------*/
static DongleUser_t s_user_db[MAX_USERS];
static uint8_t s_admin_authenticated = 0;
static uint8_t s_active_user_id = 0;
static uint8_t s_user_2fa_completed[MAX_USERS] = {0};
static uint8_t s_user_db_initialized = 0;

/* PIN Policy State ----------------------------------------------------------*/
#define PIN_POLICY_FILE             "/SYSTEM/PINPOL.DAT"
#define PIN_HISTORY_FILE            "/SYSTEM/PINHIST.DAT"
#define PIN_POLICY_MAGIC            0x4C4F5050UL  /* "PPOL" */

typedef struct {
  uint32_t magic;
  uint8_t  modifiable;      /* 1 = policy can be changed */
  uint8_t  owner;           /* PIN_POLICY_OWNER_ADMIN / PIN_POLICY_OWNER_USER */
  uint8_t  min_len;
  uint8_t  max_len;         /* Fixed: PIN_POLICY_MAX_LEN */
  uint8_t  history_size;    /* 0 = no history check */
  uint8_t  max_repeated;    /* Max consecutive identical chars, 0 = not set */
  uint8_t  numbers;         /* PIN_CHARS_PERMITTED / FORBIDDEN / MANDATORY */
  uint8_t  upper;
  uint8_t  lower;
  uint8_t  special;
} PinPolicy_t;

static PinPolicy_t s_pin_policy;
/* Previous password hashes per user, newest first */
static uint8_t s_pin_history[MAX_USERS][PIN_HISTORY_MAX][PASSWORD_HASH_LEN];

/* Token Label State ---------------------------------------------------------*/
#define TOKEN_LABEL_FILE            "/SYSTEM/LABEL.DAT"
#define TOKEN_LABEL_DEFAULT         "STM32 Crypto Dongle"
static char s_token_label[TOKEN_LABEL_MAX_LEN + 1];

/* PIN Unlock Challenge State (single use) -----------------------------------*/
static uint8_t s_unlock_challenge[UNLOCK_CHALLENGE_LEN];
static uint8_t s_unlock_challenge_valid = 0;

/* Private Function Prototypes -----------------------------------------------*/
static uint8_t GetTargetUserId(uint8_t p2);
static uint8_t GetCurrentUserId(void);
static int CheckSessionAuthorized(void);
static void UserDB_Save(void);
static void DeleteDirectoryFilesAndDir(const char *dir_path);
static void EnsureUserDirs(uint8_t user_id);
static void EnsureActiveUserDirs(void);
static uint16_t Handle_Select(const uint8_t *rx_buf, uint16_t rx_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_PivGetData(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_PivVerify(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_PivChangeRef(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_PivResetRetry(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_PivGeneralAuth(uint8_t algo, uint8_t key_ref, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_GetChallenge(uint8_t *tx_buf, uint16_t tx_max_len);

static uint16_t Handle_AdminLogin(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_AdminLogout(uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_UserAdd(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_UserRemove(uint8_t p1, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_UserList(uint8_t p1, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_UserGet(uint8_t p1, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_UserVerify(uint8_t p1, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_UserLogout(uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_UserComplete2FA(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_FidoListCreds(uint8_t p1, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_FidoDeleteCred(uint8_t p1, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_GetPinPolicy(uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_SetPinPolicy(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static void PinPolicy_Load(void);
static int PinPolicy_Check(const DongleUser_t *u, const uint8_t *pin, uint16_t len);
static void PinHistory_Push(uint8_t user_id, const uint8_t *old_hash);
static void PinHistory_Clear(uint8_t user_id);
static void TokenLabel_Load(void);
static uint16_t Handle_GetTokenLabel(uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_SetTokenLabel(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);

static uint16_t Handle_GenerateKey(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_ImportKey(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_ListKeys(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_DeleteKey(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_Encrypt(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_Decrypt(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_ListFiles(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_WriteFileChunk(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_ReadFileChunk(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_DeleteFile(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);
static uint16_t Handle_ComputeHash(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len);

/* SHA-256 Engine Constants & Helpers ----------------------------------------*/
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define SHA256_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SHA256_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define SHA256_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA256_EP0(x) (SHA256_ROR(x, 2) ^ SHA256_ROR(x, 13) ^ SHA256_ROR(x, 22))
#define SHA256_EP1(x) (SHA256_ROR(x, 6) ^ SHA256_ROR(x, 11) ^ SHA256_ROR(x, 25))
#define SHA256_SIG0(x) (SHA256_ROR(x, 7) ^ SHA256_ROR(x, 18) ^ ((x) >> 3))
#define SHA256_SIG1(x) (SHA256_ROR(x, 17) ^ SHA256_ROR(x, 19) ^ ((x) >> 10))

void Compute_SHA256(const uint8_t *data, uint16_t len, uint8_t *hash_out)
{
  uint32_t h[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  };

  uint32_t padded_len = ((len + 8 + 64) / 64) * 64;
  uint8_t *buf = (uint8_t *)s_crypto_in_buf;
  memset(buf, 0, padded_len);
  memcpy(buf, data, len);
  buf[len] = 0x80;
  uint64_t bits = (uint64_t)len * 8;
  for (int i = 0; i < 8; i++)
  {
    buf[padded_len - 1 - i] = (uint8_t)(bits >> (i * 8));
  }

  for (uint32_t offset = 0; offset < padded_len; offset += 64)
  {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
    {
      w[i] = ((uint32_t)buf[offset + i * 4] << 24) |
             ((uint32_t)buf[offset + i * 4 + 1] << 16) |
             ((uint32_t)buf[offset + i * 4 + 2] << 8) |
             ((uint32_t)buf[offset + i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++)
    {
      w[i] = SHA256_SIG1(w[i - 2]) + w[i - 7] + SHA256_SIG0(w[i - 15]) + w[i - 16];
    }

    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], h_val = h[7];

    for (int i = 0; i < 64; i++)
    {
      uint32_t t1 = h_val + SHA256_EP1(e) + SHA256_CH(e, f, g) + K256[i] + w[i];
      uint32_t t2 = SHA256_EP0(a) + SHA256_MAJ(a, b, c);
      h_val = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }

    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += h_val;
  }

  for (int i = 0; i < 8; i++)
  {
    hash_out[i * 4]     = (uint8_t)(h[i] >> 24);
    hash_out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
    hash_out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
    hash_out[i * 4 + 3] = (uint8_t)(h[i]);
  }
}

/* User Database Storage Functions -------------------------------------------*/

void UserDB_Init(void)
{
  FIL file;
  FRESULT fr;
  UINT bytes_read, bytes_written;

  if (s_user_db_initialized)
  {
    return;
  }

  printf("[USER DB] Initializing Multi-User Storage...\r\n");
  memset(s_user_2fa_completed, 0, sizeof(s_user_2fa_completed));

  /* Ensure /SYSTEM directory exists */
  DIR dir;
  fr = f_opendir(&dir, "/SYSTEM");
  if (fr != FR_OK)
  {
    f_mkdir("/SYSTEM");
  }
  else
  {
    f_closedir(&dir);
  }

  PinPolicy_Load();
  TokenLabel_Load();

  /* Try reading existing USERS.DAT */
  fr = f_open(&file, "/SYSTEM/USERS.DAT", FA_READ);
  if (fr == FR_OK)
  {
    fr = f_read(&file, s_user_db, sizeof(s_user_db), &bytes_read);
    f_close(&file);
    if (fr == FR_OK && bytes_read >= sizeof(DongleUser_t))
    {
      /* Validate that at least slot 0 (Admin) is active */
      if (s_user_db[0].is_active && s_user_db[0].user_id == 1)
      {
        int active_count = 0;
        for (int i = 0; i < MAX_USERS; i++)
        {
          if (s_user_db[i].is_active)
          {
            active_count++;
            EnsureUserDirs(s_user_db[i].user_id);
          }
        }
        printf("[USER DB] Successfully loaded %d active user record(s) from /SYSTEM/USERS.DAT\r\n", active_count);
        s_user_db_initialized = 1;
        return;
      }
    }
  }

  /* Initialize default database with Administrator account only if file is missing or corrupt */
  printf("[USER DB] Creating fresh database with default Administrator account...\r\n");
  memset(s_user_db, 0, sizeof(s_user_db));

  /* User 1: Default Admin */
  s_user_db[0].user_id = 1;
  s_user_db[0].is_active = 1;
  s_user_db[0].pin_retries_remaining = PIN_MAX_RETRIES;
  strncpy(s_user_db[0].user_name, "admin", sizeof(s_user_db[0].user_name) - 1);
  strncpy(s_user_db[0].designation, "Security Administrator", sizeof(s_user_db[0].designation) - 1);
  Compute_SHA256((const uint8_t *)"admin123", 8, s_user_db[0].password_hash);
  strncpy(s_user_db[0].validity_from, "2026-01-01", sizeof(s_user_db[0].validity_from) - 1);
  strncpy(s_user_db[0].validity_to, "2035-12-31", sizeof(s_user_db[0].validity_to) - 1);
  strncpy(s_user_db[0].office, "HQ Security Div", sizeof(s_user_db[0].office) - 1);
  strncpy(s_user_db[0].role, "Admin", sizeof(s_user_db[0].role) - 1);
  s_user_db[0].created_timestamp = HAL_GetTick();

  /* Write to file */
  fr = f_open(&file, "/SYSTEM/USERS.DAT", FA_CREATE_ALWAYS | FA_WRITE);
  if (fr == FR_OK)
  {
    fr = f_write(&file, s_user_db, sizeof(s_user_db), &bytes_written);
    if (fr == FR_OK && bytes_written == sizeof(s_user_db))
    {
      fr = f_sync(&file);
    }
    f_close(&file);
    if (fr == FR_OK && bytes_written == sizeof(s_user_db))
    {
      printf("[USER DB] Saved default /SYSTEM/USERS.DAT (%u bytes)\r\n", bytes_written);
    }
    else
    {
      printf("[USER DB ERROR] Failed to save default /SYSTEM/USERS.DAT (bytes=%u code=%d)\r\n",
             bytes_written, fr);
    }
  }
  EnsureActiveUserDirs();
  s_user_db_initialized = 1;
}

static void UserDB_Save(void)
{
  FIL file;
  FRESULT fr;
  UINT bytes_written = 0;
  fr = f_open(&file, "/SYSTEM/USERS.DAT", FA_CREATE_ALWAYS | FA_WRITE);
  if (fr == FR_OK)
  {
    fr = f_write(&file, s_user_db, sizeof(s_user_db), &bytes_written);
    if (fr == FR_OK && bytes_written == sizeof(s_user_db))
    {
      fr = f_sync(&file);
    }

    FRESULT close_result = f_close(&file);
    if (fr == FR_OK) fr = close_result;

    if (fr == FR_OK && bytes_written == sizeof(s_user_db))
    {
      printf("[USER DB] Persisted %u bytes to /SYSTEM/USERS.DAT\r\n", bytes_written);
    }
    else
    {
      printf("[USER DB ERROR] Failed to persist /SYSTEM/USERS.DAT (bytes=%u code=%d)\r\n",
             bytes_written, fr);
    }
  }
  else
  {
    printf("[USER DB ERROR] f_open /SYSTEM/USERS.DAT failed with code %d\r\n", fr);
  }
}

/* PIN Policy Storage & Enforcement ------------------------------------------*/

static void PersistFile(const char *path, const void *buf, UINT len)
{
  FIL file;
  UINT bytes_written;
  FRESULT fr = f_open(&file, path, FA_CREATE_ALWAYS | FA_WRITE);
  if (fr == FR_OK)
  {
    f_write(&file, buf, len, &bytes_written);
    f_sync(&file);
    f_close(&file);
  }
  else
  {
    printf("[PIN POLICY ERROR] f_open %s failed with code %d\r\n", path, fr);
  }
}

static void PinPolicy_Load(void)
{
  FIL file;
  UINT bytes_read;

  memset(&s_pin_policy, 0, sizeof(s_pin_policy));
  s_pin_policy.magic = PIN_POLICY_MAGIC;
  s_pin_policy.modifiable = 1;
  s_pin_policy.owner = PIN_POLICY_OWNER_ADMIN;
  s_pin_policy.min_len = 4;
  s_pin_policy.max_len = PIN_POLICY_MAX_LEN;

  if (f_open(&file, PIN_POLICY_FILE, FA_READ) == FR_OK)
  {
    PinPolicy_t stored;
    if (f_read(&file, &stored, sizeof(stored), &bytes_read) == FR_OK &&
        bytes_read == sizeof(stored) && stored.magic == PIN_POLICY_MAGIC)
    {
      s_pin_policy = stored;
    }
    f_close(&file);
  }

  memset(s_pin_history, 0, sizeof(s_pin_history));
  if (f_open(&file, PIN_HISTORY_FILE, FA_READ) == FR_OK)
  {
    if (f_read(&file, s_pin_history, sizeof(s_pin_history), &bytes_read) != FR_OK ||
        bytes_read != sizeof(s_pin_history))
    {
      memset(s_pin_history, 0, sizeof(s_pin_history));
    }
    f_close(&file);
  }

  printf("[PIN POLICY] min_len=%u history=%u max_repeated=%u num/up/low/spec=%u/%u/%u/%u\r\n",
         s_pin_policy.min_len, s_pin_policy.history_size, s_pin_policy.max_repeated,
         s_pin_policy.numbers, s_pin_policy.upper, s_pin_policy.lower, s_pin_policy.special);
}

static int PinPolicy_ClassOk(uint8_t rule, uint16_t count, const char *name)
{
  if (rule == PIN_CHARS_FORBIDDEN && count > 0)
  {
    printf("[PIN POLICY] Rejected: %s are forbidden\r\n", name);
    return 0;
  }
  if (rule == PIN_CHARS_MANDATORY && count == 0)
  {
    printf("[PIN POLICY] Rejected: %s are mandatory\r\n", name);
    return 0;
  }
  return 1;
}

/* Returns 1 if the new PIN satisfies the PIN policy for user u */
static int PinPolicy_Check(const DongleUser_t *u, const uint8_t *pin, uint16_t len)
{
  const PinPolicy_t *p = &s_pin_policy;

  if (len < p->min_len || len > p->max_len)
  {
    printf("[PIN POLICY] Rejected: length %u not in %u..%u\r\n", len, p->min_len, p->max_len);
    return 0;
  }

  if (p->max_repeated > 0)
  {
    uint16_t run = 1;
    for (uint16_t i = 1; i < len; i++)
    {
      run = (pin[i] == pin[i - 1]) ? (uint16_t)(run + 1) : 1;
      if (run > p->max_repeated)
      {
        printf("[PIN POLICY] Rejected: more than %u consecutive repeated characters\r\n", p->max_repeated);
        return 0;
      }
    }
  }

  uint16_t n_num = 0, n_up = 0, n_low = 0, n_spec = 0;
  for (uint16_t i = 0; i < len; i++)
  {
    if (pin[i] >= '0' && pin[i] <= '9') n_num++;
    else if (pin[i] >= 'A' && pin[i] <= 'Z') n_up++;
    else if (pin[i] >= 'a' && pin[i] <= 'z') n_low++;
    else n_spec++;
  }
  if (!PinPolicy_ClassOk(p->numbers, n_num, "numbers") ||
      !PinPolicy_ClassOk(p->upper, n_up, "upper case letters") ||
      !PinPolicy_ClassOk(p->lower, n_low, "lower case letters") ||
      !PinPolicy_ClassOk(p->special, n_spec, "special characters"))
  {
    return 0;
  }

  if (p->history_size > 0)
  {
    uint8_t hash[32];
    Compute_SHA256(pin, len, hash);
    if (memcmp(hash, u->password_hash, 32) == 0)
    {
      printf("[PIN POLICY] Rejected: new PIN equals current PIN\r\n");
      return 0;
    }
    for (uint8_t i = 0; i < p->history_size && i < PIN_HISTORY_MAX; i++)
    {
      if (memcmp(hash, s_pin_history[u->user_id - 1][i], 32) == 0)
      {
        printf("[PIN POLICY] Rejected: PIN used in the last %u PINs\r\n", p->history_size);
        return 0;
      }
    }
  }
  return 1;
}

static void PinHistory_Push(uint8_t user_id, const uint8_t *old_hash)
{
  if (user_id < 1 || user_id > MAX_USERS) return;
  uint8_t (*hist)[PASSWORD_HASH_LEN] = s_pin_history[user_id - 1];
  memmove(hist[1], hist[0], (PIN_HISTORY_MAX - 1) * PASSWORD_HASH_LEN);
  memcpy(hist[0], old_hash, PASSWORD_HASH_LEN);
  PersistFile(PIN_HISTORY_FILE, s_pin_history, sizeof(s_pin_history));
}

static void PinHistory_Clear(uint8_t user_id)
{
  if (user_id < 1 || user_id > MAX_USERS) return;
  memset(s_pin_history[user_id - 1], 0, sizeof(s_pin_history[0]));
  PersistFile(PIN_HISTORY_FILE, s_pin_history, sizeof(s_pin_history));
}

/* Token Label Storage -------------------------------------------------------*/

static void TokenLabel_Load(void)
{
  FIL file;
  UINT bytes_read = 0;

  memset(s_token_label, 0, sizeof(s_token_label));
  if (f_open(&file, TOKEN_LABEL_FILE, FA_READ) == FR_OK)
  {
    f_read(&file, s_token_label, TOKEN_LABEL_MAX_LEN, &bytes_read);
    f_close(&file);
  }
  if (bytes_read == 0 || s_token_label[0] == 0)
  {
    strncpy(s_token_label, TOKEN_LABEL_DEFAULT, TOKEN_LABEL_MAX_LEN);
  }
  printf("[TOKEN] Label: '%s'\r\n", s_token_label);
}

uint8_t UserDB_IsAdminAuthenticated(void)
{
  return s_admin_authenticated;
}

void UserDB_SetAdminAuthenticated(uint8_t auth)
{
  s_admin_authenticated = auth;
}

uint8_t UserDB_GetActiveUserId(void)
{
  return s_active_user_id;
}

DongleUser_t *UserDB_GetActiveUser(void)
{
  int idx = s_active_user_id - 1;
  if (idx < 0 || idx >= MAX_USERS || !s_user_db[idx].is_active)
  {
    return &s_user_db[0]; /* Default to admin */
  }
  return &s_user_db[idx];
}

uint8_t UserDB_Is2FACompleted(uint8_t user_id)
{
  if (user_id == 1) return 1; /* Admin is always exempt from 2FA */
  int idx = user_id - 1;
  if (idx < 0 || idx >= MAX_USERS) return 0;
  return s_user_2fa_completed[idx];
}

void UserDB_Set2FACompleted(uint8_t user_id, uint8_t completed)
{
  int idx = user_id - 1;
  if (idx >= 0 && idx < MAX_USERS)
  {
    s_user_2fa_completed[idx] = completed;
  }
}

static int CheckSessionAuthorized(void)
{
  if (s_admin_authenticated) return 1;
  if (s_active_user_id > 1 && s_active_user_id <= MAX_USERS)
  {
    int slot = s_active_user_id - 1;
    return s_user_2fa_completed[slot];
  }
  return 0;
}

/* Admin authenticated either by ADMIN_LOGIN or by PIV VERIFY of the admin PIN (PKCS#11 C_Login) */
static uint8_t IsAdminSessionActive(void)
{
  return s_admin_authenticated || (s_active_user_id == 1 && s_user_2fa_completed[0]);
}

static uint8_t GetTargetUserId(uint8_t p2)
{
  if (p2 == 1)
  {
    /* Explicitly targeting Admin vault / keys */
    return IsAdminSessionActive() ? 1 : 0;
  }
  else if (p2 > 1 && p2 <= MAX_USERS)
  {
    /* Explicitly targeting Client user vault / keys */
    if (s_admin_authenticated)
    {
      return p2; /* Authenticated Admin has supervisory access */
    }
    if (s_active_user_id == p2 && s_user_2fa_completed[p2 - 1])
    {
      return p2; /* Authenticated Client has access to own vault */
    }
    return 0;
  }
  else
  {
    /* p2 == 0: Fallback when target is unspecified */
    if (s_active_user_id > 1 && s_active_user_id <= MAX_USERS && s_user_2fa_completed[s_active_user_id - 1])
    {
      return s_active_user_id;
    }
    if (s_active_user_id == 1 && IsAdminSessionActive())
    {
      return 1;
    }
    return 0;
  }
}

static uint8_t GetCurrentUserId(void)
{
  if (s_active_user_id > 1 && s_active_user_id <= MAX_USERS && s_user_2fa_completed[s_active_user_id - 1])
  {
    return s_active_user_id;
  }
  if (s_admin_authenticated)
  {
    return 1;
  }
  return 0;
}

/* Public Functions ----------------------------------------------------------*/

void APDU_ResetSession(void)
{
  s_admin_authenticated = 0;
  s_active_user_id = 0;
  memset(s_user_2fa_completed, 0, sizeof(s_user_2fa_completed));
  printf("[APDU] Session reset. Active user: 0 (Logged out)\r\n");
}

void APDU_Init(void)
{
  printf("[APDU] Initializing APDU / PKCS#11 Protocol Engine...\r\n");
  APDU_ResetSession();
}

/**
  * @brief Processes an incoming APDU frame and writes response into tx_buf.
  * @param rx_buf Pointer to received APDU bytes
  * @param rx_len Length of received APDU frame
  * @param tx_buf Response buffer
  * @param tx_max_len Maximum capacity of tx_buf
  * @retval Length of response in bytes (including SW1 SW2)
  */
uint16_t APDU_ProcessFrame(const uint8_t *rx_buf, uint16_t rx_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  if (tx_max_len > 256)
  {
    tx_max_len = 256; /* Strictly enforce ISO 7816 short APDU response limit */
  }

  if (rx_buf == NULL || tx_buf == NULL || rx_len < 4 || tx_max_len < 2)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint8_t cla = rx_buf[0];
  uint8_t ins = rx_buf[1];
  uint8_t p1  = rx_buf[2];
  uint8_t p2  = rx_buf[3];

  /* Validate Class */
  if (cla != APDU_CLA_ISO7816 && cla != APDU_CLA_PROPRIETARY)
  {
    tx_buf[0] = (APDU_SW_CLA_NOT_SUPPORTED >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_CLA_NOT_SUPPORTED & 0xFF;
    return 2;
  }

  uint16_t lc = 0;
  const uint8_t *data = NULL;

  if (rx_len > 4)
  {
    lc = rx_buf[4];
    if (rx_len >= 5 + lc)
    {
      data = &rx_buf[5];
    }
    else
    {
      lc = rx_len - 5;
      data = &rx_buf[5];
    }
  }

  printf("[APDU] RX CLA:0x%02X INS:0x%02X P1:0x%02X P2:0x%02X Lc:%d\r\n", cla, ins, p1, p2, lc);

  /* ISO 7816-4 / NIST SP 800-73 PIV Instructions */
  if (cla == APDU_CLA_ISO7816)
  {
    switch (ins)
    {
      case APDU_INS_SELECT:
        return Handle_Select(rx_buf, rx_len, tx_buf, tx_max_len);

      case APDU_INS_PIV_GET_DATA:
        return Handle_PivGetData(data, lc, tx_buf, tx_max_len);

      case APDU_INS_PIV_VERIFY:
        return Handle_PivVerify(p1, p2, data, lc, tx_buf, tx_max_len);

      case APDU_INS_PIV_CHANGE_REF:
        return Handle_PivChangeRef(p1, p2, data, lc, tx_buf, tx_max_len);

      case APDU_INS_PIV_RESET_RETRY:
        return Handle_PivResetRetry(p1, p2, data, lc, tx_buf, tx_max_len);

      case APDU_INS_PIV_GENERAL_AUTH:
        return Handle_PivGeneralAuth(p1, p2, data, lc, tx_buf, tx_max_len);

      case APDU_INS_GET_CHALLENGE:
        return Handle_GetChallenge(tx_buf, tx_max_len);

      default:
        printf("[APDU] Unsupported ISO INS: 0x%02X\r\n", ins);
        tx_buf[0] = (APDU_SW_INS_NOT_SUPPORTED >> 8) & 0xFF;
        tx_buf[1] = APDU_SW_INS_NOT_SUPPORTED & 0xFF;
        return 2;
    }
  }

  /* CLA_PROPRIETARY (0x80) */
  switch (ins)
  {
    /* Multi-User & Admin Management */
    case APDU_INS_ADMIN_LOGIN:
      return Handle_AdminLogin(data, lc, tx_buf, tx_max_len);

    case APDU_INS_ADMIN_LOGOUT:
      return Handle_AdminLogout(tx_buf, tx_max_len);

    case APDU_INS_USER_ADD:
      return Handle_UserAdd(data, lc, tx_buf, tx_max_len);

    case APDU_INS_USER_REMOVE:
      return Handle_UserRemove(p1, data, lc, tx_buf, tx_max_len);

    case APDU_INS_USER_LIST:
      return Handle_UserList(p1, tx_buf, tx_max_len);

    case APDU_INS_USER_GET:
      return Handle_UserGet(p1, tx_buf, tx_max_len);

    case APDU_INS_USER_VERIFY:
      return Handle_UserVerify(p1, data, lc, tx_buf, tx_max_len);

    case APDU_INS_USER_COMPLETE_2FA:
      return Handle_UserComplete2FA(data, lc, tx_buf, tx_max_len);

    case APDU_INS_FIDO_LIST_CREDS:
      return Handle_FidoListCreds(p1, tx_buf, tx_max_len);

    case APDU_INS_FIDO_DELETE_CRED:
      return Handle_FidoDeleteCred(p1, data, lc, tx_buf, tx_max_len);

    case APDU_INS_USER_LOGOUT:
      return Handle_UserLogout(tx_buf, tx_max_len);

    case APDU_INS_GET_PIN_POLICY:
      return Handle_GetPinPolicy(tx_buf, tx_max_len);

    case APDU_INS_SET_PIN_POLICY:
      return Handle_SetPinPolicy(data, lc, tx_buf, tx_max_len);

    case APDU_INS_GET_TOKEN_LABEL:
      return Handle_GetTokenLabel(tx_buf, tx_max_len);

    case APDU_INS_SET_TOKEN_LABEL:
      return Handle_SetTokenLabel(data, lc, tx_buf, tx_max_len);

    /* Cryptographic Keys & File Vault */
    case APDU_INS_GENERATE_KEY:
      return Handle_GenerateKey(p1, p2, tx_buf, tx_max_len);

    case APDU_INS_IMPORT_KEY:
      return Handle_ImportKey(p1, p2, data, lc, tx_buf, tx_max_len);

    case APDU_INS_LIST_KEYS:
      return Handle_ListKeys(p1, p2, tx_buf, tx_max_len);

    case APDU_INS_DELETE_KEY:
      return Handle_DeleteKey(p1, p2, tx_buf, tx_max_len);

    case APDU_INS_ENCRYPT_DATA:
      return Handle_Encrypt(p1, p2, data, lc, tx_buf, tx_max_len);

    case APDU_INS_DECRYPT_DATA:
      return Handle_Decrypt(p1, p2, data, lc, tx_buf, tx_max_len);

    case APDU_INS_LIST_FILES:
      return Handle_ListFiles(p1, p2, tx_buf, tx_max_len);

    case APDU_INS_WRITE_FILE_CHUNK:
      return Handle_WriteFileChunk(p1, p2, data, lc, tx_buf, tx_max_len);

    case APDU_INS_READ_FILE_CHUNK:
      return Handle_ReadFileChunk(p1, p2, data, lc, tx_buf, tx_max_len);

    case APDU_INS_DELETE_FILE:
      return Handle_DeleteFile(p1, p2, data, lc, tx_buf, tx_max_len);

    case APDU_INS_COMPUTE_HASH:
      return Handle_ComputeHash(p1, p2, data, lc, tx_buf, tx_max_len);

    default:
      printf("[APDU] Unsupported INS: 0x%02X\r\n", ins);
      tx_buf[0] = (APDU_SW_INS_NOT_SUPPORTED >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_INS_NOT_SUPPORTED & 0xFF;
      return 2;
  }
}

/* Private Implementation ----------------------------------------------------*/

static uint16_t Handle_Select(const uint8_t *rx_buf, uint16_t rx_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  /* Do not reset session on AID select so multiple tools can connect concurrently */
  /* NIST SP 800-73 PIV AID: A0 00 00 03 08 00 00 10 00 (full or partial AID, ISO 7816-4 select by DF name) */
  uint8_t aid_len = (rx_len >= 5) ? rx_buf[4] : 0;
  uint8_t cmp_len = (aid_len < 9) ? aid_len : 9;
  if (rx_buf[2] == 0x04 && aid_len >= 5 && rx_len >= 5 + cmp_len &&
      memcmp(&rx_buf[5], "\xA0\x00\x00\x03\x08\x00\x00\x10\x00", cmp_len) == 0)
  {
    printf("[APDU] Selected PIV Application AID\r\n");
    static const uint8_t piv_prop[] = {
      0x61, 0x11, 0x4F, 0x0B,
      0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
      0x79, 0x02, 0x00, 0x00
    };
    memcpy(tx_buf, piv_prop, sizeof(piv_prop));
    tx_buf[sizeof(piv_prop)]     = 0x90;
    tx_buf[sizeof(piv_prop) + 1] = 0x00;
    return sizeof(piv_prop) + 2;
  }

  /* Any other application / file is not present. Answering 9000 here made OpenSC
   * bind the MuscleApplet driver instead of PIV ("token not recognized"). */
  printf("[APDU] SELECT of unknown application/file rejected (P1:0x%02X Lc:%d)\r\n", rx_buf[2], aid_len);
  tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
  tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
  return 2;
}

static uint16_t Handle_PivGetData(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  if (data == NULL || data_len < 2 || tx_max_len < 64)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint32_t req_tag = 0;
  if (data[0] == 0x5C && data_len >= 2)
  {
    uint8_t tag_len = data[1];
    if (tag_len == 1 && data_len >= 3)
    {
      req_tag = data[2];
    }
    else if (tag_len == 2 && data_len >= 4)
    {
      req_tag = ((uint32_t)data[2] << 8) | data[3];
    }
    else if (tag_len == 3 && data_len >= 5)
    {
      req_tag = ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 8) | data[4];
    }
  }

  uint16_t out_len = 0;

  if (req_tag == PIV_TAG_DISCOVERY) /* 0x7E Discovery Object */
  {
    static const uint8_t disc[] = {
      0x7E, 0x12,
      0x4F, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
      0x5F, 0x2F, 0x02, 0x40, 0x00
    };
    memcpy(tx_buf, disc, sizeof(disc));
    out_len = sizeof(disc);
  }
  else if (req_tag == PIV_TAG_CHUID) /* 0x5FC102 CHUID */
  {
    uint8_t idx = 0;
    tx_buf[idx++] = 0x53; /* Data container */
    uint8_t len_pos = idx++; /* Length, filled in below */
    /* NIST SP 800-73-4 CHUID tags: 0x30 FASC-N, 0x34 GUID, 0x35 Expiration, 0xFE EDC.
     * OpenSC reads the card serial number (PKCS#11 "Hardware ID") from the GUID. */
    /* FASC-N (Tag 0x30, 25 bytes): non-federal issuer value (agency 9999, system 9999,
     * credential 999999). With agency code 9999 OpenSC takes the serial from the GUID. */
    static const uint8_t fascn_non_federal[25] = {
      0xD4, 0xE7, 0x39, 0xDA, 0x73, 0x9C, 0xED, 0x39, 0xCE, 0x73, 0x9D, 0x83, 0x68,
      0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xC8, 0x42, 0x10, 0xC3, 0xEB
    };
    tx_buf[idx++] = 0x30;
    tx_buf[idx++] = 0x19;
    memcpy(&tx_buf[idx], fascn_non_federal, 25);
    idx += 25;
    /* Card GUID (Tag 0x34, 16 bytes using MCU UID) */
    tx_buf[idx++] = 0x34;
    tx_buf[idx++] = 0x10;
    uint32_t uid0 = *(uint32_t *)0x1FF1E800;
    uint32_t uid1 = *(uint32_t *)0x1FF1E804;
    uint32_t uid2 = *(uint32_t *)0x1FF1E808;
    uint32_t uid3 = 0x48375300;
    memcpy(&tx_buf[idx], &uid0, 4);
    memcpy(&tx_buf[idx + 4], &uid1, 4);
    memcpy(&tx_buf[idx + 8], &uid2, 4);
    memcpy(&tx_buf[idx + 12], &uid3, 4);
    idx += 16;
    /* Expiration Date (Tag 0x35, 8 bytes: 20351231) */
    tx_buf[idx++] = 0x35;
    tx_buf[idx++] = 0x08;
    memcpy(&tx_buf[idx], "20351231", 8);
    idx += 8;
    /* Error Detection Code (Tag 0xFE, 0 bytes) */
    tx_buf[idx++] = 0xFE;
    tx_buf[idx++] = 0x00;

    tx_buf[len_pos] = idx - 2;
    out_len = idx;
  }
  else if (req_tag == PIV_TAG_CCC) /* 0x5FC107 Card Capability Container */
  {
    uint8_t idx = 0;
    tx_buf[idx++] = 0x53;
    tx_buf[idx++] = 0x1B;
    tx_buf[idx++] = 0xF0; tx_buf[idx++] = 0x15;
    memset(&tx_buf[idx], 0x01, 21); idx += 21;
    tx_buf[idx++] = 0xF1; tx_buf[idx++] = 0x01; tx_buf[idx++] = 0x20;
    tx_buf[idx++] = 0xFE; tx_buf[idx++] = 0x00;
    out_len = idx;
  }
  else if (req_tag == PIV_TAG_PRINTED_INFO) /* 0x5FC108 Printed Information */
  {
    DongleUser_t *u = UserDB_GetActiveUser();
    uint8_t idx = 0;
    tx_buf[idx++] = 0x53;
    uint8_t len_pos = idx++;

    uint8_t un_len = (uint8_t)strlen(u->user_name);
    tx_buf[idx++] = 0x01; tx_buf[idx++] = un_len;
    memcpy(&tx_buf[idx], u->user_name, un_len); idx += un_len;

    uint8_t des_len = (uint8_t)strlen(u->designation);
    tx_buf[idx++] = 0x02; tx_buf[idx++] = des_len;
    memcpy(&tx_buf[idx], u->designation, des_len); idx += des_len;

    char val_str[26];
    snprintf(val_str, sizeof(val_str), "%s/%s", u->validity_from, u->validity_to);
    uint8_t val_len = (uint8_t)strlen(val_str);
    tx_buf[idx++] = 0x03; tx_buf[idx++] = val_len;
    memcpy(&tx_buf[idx], val_str, val_len); idx += val_len;

    uint8_t off_len = (uint8_t)strlen(u->office);
    tx_buf[idx++] = 0x04; tx_buf[idx++] = off_len;
    memcpy(&tx_buf[idx], u->office, off_len); idx += off_len;

    uint8_t role_len = (uint8_t)strlen(u->role);
    tx_buf[idx++] = 0x05; tx_buf[idx++] = role_len;
    memcpy(&tx_buf[idx], u->role, role_len); idx += role_len;

    tx_buf[idx++] = 0xFE; tx_buf[idx++] = 0x00;

    tx_buf[len_pos] = idx - 2;
    out_len = idx;
  }
  else
  {
    tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
    return 2;
  }

  tx_buf[out_len++] = 0x90;
  tx_buf[out_len++] = 0x00;
  return out_len;
}

/* Length of a PIN without its trailing 0xFF padding (added by PIV clients such as OpenSC) */
static uint16_t PivPinLength(const uint8_t *pin, uint16_t len)
{
  while (len > 0 && pin[len - 1] == 0xFF)
  {
    len--;
  }
  return len;
}

static uint16_t Handle_PivVerify(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  DongleUser_t *u = UserDB_GetActiveUser();

  if (p2 != 0x80 && p2 != 0x00)
  {
    tx_buf[0] = (APDU_SW_INCORRECT_P1P2 >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INCORRECT_P1P2 & 0xFF;
    return 2;
  }

  /* SP 800-73-4: P1 = 0xFF resets the PIN security status (PKCS#11 C_Logout) */
  if (p1 == 0xFF)
  {
    if (s_active_user_id != 0 && s_active_user_id == u->user_id)
    {
      s_user_2fa_completed[u->user_id - 1] = 0;
      s_active_user_id = 0;
      printf("[PIV] PIN security status reset for User '%s'\r\n", u->user_name);
    }
    tx_buf[0] = 0x90;
    tx_buf[1] = 0x00;
    return 2;
  }

  if (data_len == 0 || data == NULL)
  {
    if (u->pin_retries_remaining == 0)
    {
      tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
      return 2;
    }
    /* SP 800-73-4: empty VERIFY returns 9000 when the PIN is already verified
     * (OpenSC uses this for C_GetSessionInfo login state) */
    if (s_active_user_id != 0 && s_active_user_id == u->user_id)
    {
      tx_buf[0] = 0x90;
      tx_buf[1] = 0x00;
      return 2;
    }
    tx_buf[0] = 0x63;
    tx_buf[1] = 0xC0 | (u->pin_retries_remaining & 0x0F);
    return 2;
  }

  if (u->pin_retries_remaining == 0)
  {
    tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
    return 2;
  }

  uint8_t pin_hash[32];
  Compute_SHA256(data, PivPinLength(data, data_len), pin_hash);

  if (memcmp(pin_hash, u->password_hash, 32) == 0)
  {
    uint8_t retries_reset = (u->pin_retries_remaining != PIN_MAX_RETRIES);
    u->pin_retries_remaining = PIN_MAX_RETRIES;
    s_active_user_id = u->user_id;
    if (u->user_id == 1)
    {
      s_user_2fa_completed[0] = 1; /* Admin does not require 2FA */
    }
    else
    {
      s_user_2fa_completed[u->user_id - 1] = 0; /* Client must complete 2FA */
    }
    EnsureUserDirs(u->user_id);
    if (retries_reset)
    {
      UserDB_Save();
    }
    printf("[PIV] PIN Verification Successful for User '%s' (ID %d)\r\n", u->user_name, u->user_id);
    tx_buf[0] = 0x90;
    tx_buf[1] = 0x00;
    return 2;
  }
  else
  {
    if (u->pin_retries_remaining > 0) u->pin_retries_remaining--;
    UserDB_Save();
    printf("[PIV] PIN Verification Failed. Remaining: %d\r\n", u->pin_retries_remaining);
    if (u->pin_retries_remaining == 0)
    {
      tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
      return 2;
    }
    tx_buf[0] = 0x63;
    tx_buf[1] = 0xC0 | (u->pin_retries_remaining & 0x0F);
    return 2;
  }
}

/**
  * @brief CHANGE REFERENCE DATA (INS 0x24): verifies the current PIN, then stores the new one.
  *        Accepted data formats:
  *        - NIST SP 800-73-4 (OpenSC / PKCS#11 C_SetPIN): Lc = 16,
  *          old PIN (8 bytes, 0xFF padded) || new PIN (8 bytes, 0xFF padded)
  *        - Length-prefixed (dongle tools, PINs longer than 8 chars):
  *          [old_len][old PIN][new_len][new PIN]
  *        PINs are printable characters, so a first byte < 0x20 can only be a length prefix.
  */
static uint16_t Handle_PivChangeRef(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)p1; (void)tx_max_len;
  DongleUser_t *u = UserDB_GetActiveUser();

  if (p2 != 0x80 && p2 != 0x00)
  {
    tx_buf[0] = (APDU_SW_INCORRECT_P1P2 >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INCORRECT_P1P2 & 0xFF;
    return 2;
  }

  const uint8_t *old_pin = NULL;
  const uint8_t *new_pin = NULL;
  uint16_t old_len = 0;
  uint16_t new_len = 0;

  if (data != NULL && data_len >= 4 && data[0] < 0x20)
  {
    old_len = data[0];
    if (1 + old_len < data_len)
    {
      new_len = data[1 + old_len];
      if (2 + old_len + new_len == data_len)
      {
        old_pin = &data[1];
        new_pin = &data[2 + old_len];
      }
    }
  }
  else if (data != NULL && data_len == 2 * PIV_PIN_BLOCK_LEN)
  {
    old_pin = data;
    old_len = PivPinLength(data, PIV_PIN_BLOCK_LEN);
    new_pin = &data[PIV_PIN_BLOCK_LEN];
    new_len = PivPinLength(new_pin, PIV_PIN_BLOCK_LEN);
  }

  if (old_pin == NULL || new_pin == NULL || old_len == 0 || new_len == 0)
  {
    printf("[PIV] CHANGE REFERENCE DATA rejected: malformed old/new PIN block (Lc=%d)\r\n", data_len);
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  if (u->pin_retries_remaining == 0)
  {
    tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
    return 2;
  }

  /* 1. Verify current PIN */
  uint8_t pin_hash[32];
  Compute_SHA256(old_pin, old_len, pin_hash);

  if (memcmp(pin_hash, u->password_hash, 32) != 0)
  {
    if (u->pin_retries_remaining > 0) u->pin_retries_remaining--;
    UserDB_Save();
    printf("[PIV] Change PIN failed for User '%s': current PIN incorrect. Remaining: %d\r\n",
           u->user_name, u->pin_retries_remaining);
    if (u->pin_retries_remaining == 0)
    {
      tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
      return 2;
    }
    tx_buf[0] = 0x63;
    tx_buf[1] = 0xC0 | (u->pin_retries_remaining & 0x0F);
    return 2;
  }

  /* 2. Enforce PIN policy on the new PIN */
  if (!PinPolicy_Check(u, new_pin, new_len))
  {
    tx_buf[0] = (APDU_SW_WRONG_DATA >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_DATA & 0xFF;
    return 2;
  }

  /* 3. Store new PIN, remember the old one for the PIN history */
  PinHistory_Push(u->user_id, u->password_hash);
  Compute_SHA256(new_pin, new_len, u->password_hash);
  u->pin_retries_remaining = PIN_MAX_RETRIES;
  UserDB_Save();
  printf("[PIV] Changed PIN for User '%s' (current PIN verified)\r\n", u->user_name);
  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

/* GET CHALLENGE: 8 random bytes for the PIN unlock challenge-response (single use) */
static uint16_t Handle_GetChallenge(uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  Generate_Random_Bytes(s_unlock_challenge, UNLOCK_CHALLENGE_LEN);
  s_unlock_challenge_valid = 1;
  memcpy(tx_buf, s_unlock_challenge, UNLOCK_CHALLENGE_LEN);
  tx_buf[UNLOCK_CHALLENGE_LEN]     = 0x90;
  tx_buf[UNLOCK_CHALLENGE_LEN + 1] = 0x00;
  return UNLOCK_CHALLENGE_LEN + 2;
}

/**
  * @brief RESET RETRY COUNTER (INS 0x2C): unblocks a user PIN and sets a new one.
  *        Authorized by the Administrator through challenge-response (admin password
  *        never sent): data = response(8) || new PIN, response = first 8 bytes of
  *        SHA-256(admin password hash || challenge from GET CHALLENGE).
  *        P1 = target user id (1..16), 0 = current PIV PIN user.
  */
static uint16_t Handle_PivResetRetry(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  DongleUser_t *admin = &s_user_db[0];

  if (p2 != 0x80 && p2 != 0x00)
  {
    tx_buf[0] = (APDU_SW_INCORRECT_P1P2 >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INCORRECT_P1P2 & 0xFF;
    return 2;
  }

  DongleUser_t *u = NULL;
  if (p1 == 0)
  {
    u = UserDB_GetActiveUser();
  }
  else if (p1 <= MAX_USERS && s_user_db[p1 - 1].is_active)
  {
    u = &s_user_db[p1 - 1];
  }
  if (u == NULL)
  {
    tx_buf[0] = (APDU_SW_RECORD_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_RECORD_NOT_FOUND & 0xFF;
    return 2;
  }

  uint16_t new_len = (data != NULL && data_len > UNLOCK_CHALLENGE_LEN) ?
                     PivPinLength(&data[UNLOCK_CHALLENGE_LEN], data_len - UNLOCK_CHALLENGE_LEN) : 0;
  if (new_len == 0)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }
  const uint8_t *new_pin = &data[UNLOCK_CHALLENGE_LEN];

  /* A challenge must have been issued; it is consumed by this attempt */
  if (!s_unlock_challenge_valid)
  {
    tx_buf[0] = (APDU_SW_CONDITIONS_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_CONDITIONS_NOT_SAT & 0xFF;
    return 2;
  }
  s_unlock_challenge_valid = 0;

  /* A blocked Administrator cannot authorize unlocks (prevents guessing the admin password) */
  if (admin->pin_retries_remaining == 0)
  {
    tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
    return 2;
  }

  uint8_t msg[PASSWORD_HASH_LEN + UNLOCK_CHALLENGE_LEN];
  uint8_t expected[32];
  memcpy(msg, admin->password_hash, PASSWORD_HASH_LEN);
  memcpy(&msg[PASSWORD_HASH_LEN], s_unlock_challenge, UNLOCK_CHALLENGE_LEN);
  Compute_SHA256(msg, sizeof(msg), expected);

  uint8_t diff = 0;
  for (int i = 0; i < UNLOCK_CHALLENGE_LEN; i++)
  {
    diff |= (uint8_t)(expected[i] ^ data[i]);
  }
  if (diff != 0)
  {
    if (admin->pin_retries_remaining > 0) admin->pin_retries_remaining--;
    UserDB_Save();
    printf("[PIV] Unlock rejected: wrong admin response. Admin retries: %d\r\n", admin->pin_retries_remaining);
    if (admin->pin_retries_remaining == 0)
    {
      tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
      return 2;
    }
    tx_buf[0] = 0x63;
    tx_buf[1] = 0xC0 | (admin->pin_retries_remaining & 0x0F);
    return 2;
  }
  admin->pin_retries_remaining = PIN_MAX_RETRIES;

  if (!PinPolicy_Check(u, new_pin, new_len))
  {
    UserDB_Save();
    tx_buf[0] = (APDU_SW_WRONG_DATA >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_DATA & 0xFF;
    return 2;
  }

  PinHistory_Push(u->user_id, u->password_hash);
  Compute_SHA256(new_pin, new_len, u->password_hash);
  u->pin_retries_remaining = PIN_MAX_RETRIES;
  UserDB_Save();
  printf("[PIV] User '%s' unlocked by Administrator, new PIN set\r\n", u->user_name);
  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_PivGeneralAuth(uint8_t algo, uint8_t key_ref, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)algo; (void)key_ref;
  if (data == NULL || data_len < 2 || tx_max_len < 64)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  const uint8_t *challenge = NULL;
  uint8_t chal_len = 0;

  if (data[0] == 0x7C && data_len >= 4)
  {
    uint8_t idx = 2;
    while (idx < data_len)
    {
      uint8_t tag = data[idx++];
      if (idx >= data_len) break;
      uint8_t len = data[idx++];
      if (tag == 0x81 && idx + len <= data_len)
      {
        challenge = &data[idx];
        chal_len = len;
        break;
      }
      idx += len;
    }
  }

  if (challenge == NULL || chal_len == 0)
  {
    challenge = data;
    chal_len = (data_len > 32) ? 32 : (uint8_t)data_len;
  }

  uint8_t padded_len = ((chal_len + 15) / 16) * 16;
  if (padded_len == 0) padded_len = 16;

  memset(s_crypto_in_buf, 0, padded_len);
  memcpy(s_crypto_in_buf, challenge, chal_len);

  static const uint8_t piv_auth_key[32] = {
    0x50, 0x49, 0x56, 0x2D, 0x41, 0x55, 0x54, 0x48,
    0x2D, 0x53, 0x45, 0x43, 0x55, 0x52, 0x49, 0x54,
    0x59, 0x2D, 0x4B, 0x45, 0x59, 0x2D, 0x48, 0x37,
    0x35, 0x33, 0x2D, 0x4E, 0x55, 0x43, 0x4C, 0x45
  };
  memset(s_iv_buf, 0, 16);

  hcryp.Init.DataType = CRYP_DATATYPE_8B;
  hcryp.Init.KeySize = CRYP_KEYSIZE_256B;
  hcryp.Init.pKey = (uint32_t *)piv_auth_key;
  hcryp.Init.pInitVect = (uint32_t *)s_iv_buf;
  hcryp.Init.Algorithm = CRYP_AES_CBC;
  hcryp.Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;
  HAL_CRYP_Init(&hcryp);
  HAL_CRYP_Encrypt(&hcryp, (uint32_t *)s_crypto_in_buf, padded_len, (uint32_t *)s_crypto_out_buf, 1000);

  uint8_t resp_idx = 0;
  tx_buf[resp_idx++] = 0x7C;
  tx_buf[resp_idx++] = padded_len + 2;
  tx_buf[resp_idx++] = 0x82;
  tx_buf[resp_idx++] = padded_len;
  memcpy(&tx_buf[resp_idx], s_crypto_out_buf, padded_len);
  resp_idx += padded_len;

  tx_buf[resp_idx++] = 0x90;
  tx_buf[resp_idx++] = 0x00;

  printf("[PIV] GENERAL AUTHENTICATE completed: %d bytes response\r\n", padded_len);
  return resp_idx;
}

/* Admin & Multi-User Handlers -----------------------------------------------*/

static uint16_t Handle_AdminLogin(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (data == NULL || data_len == 0)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint8_t hash[32];
  Compute_SHA256(data, data_len, hash);

  if (memcmp(hash, s_user_db[0].password_hash, 32) == 0)
  {
    s_admin_authenticated = 1;
    s_active_user_id = 1;
    s_user_2fa_completed[0] = 1; /* Admin is exempt from 2FA */
    EnsureUserDirs(1);
    printf("[ADMIN] Admin login successful. Active user set to 1 (2FA exempt).\r\n");
    tx_buf[0] = 0x90;
    tx_buf[1] = 0x00;
    return 2;
  }
  else
  {
    printf("[ADMIN] Admin login failed: incorrect password.\r\n");
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }
}

static uint16_t Handle_AdminLogout(uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  s_admin_authenticated = 0;
  s_user_2fa_completed[0] = 0;
  if (s_active_user_id == 1)
  {
    s_active_user_id = 0;
  }
  printf("[ADMIN] Admin logged out. Admin session cleared.\r\n");
  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

/* GET PIN POLICY: readable without login (like PKCS#11 token policy objects) */
static uint16_t Handle_GetPinPolicy(uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  const PinPolicy_t *p = &s_pin_policy;
  uint16_t idx = 0;

  tx_buf[idx++] = p->modifiable;
  tx_buf[idx++] = p->owner;
  memset(&tx_buf[idx], 0, 6);   /* min age, max age, warn period: not supported */
  idx += 6;
  tx_buf[idx++] = p->min_len;
  tx_buf[idx++] = p->max_len;
  tx_buf[idx++] = p->history_size;
  tx_buf[idx++] = p->max_repeated;
  tx_buf[idx++] = p->numbers;
  tx_buf[idx++] = p->upper;
  tx_buf[idx++] = p->lower;
  tx_buf[idx++] = p->special;
  memset(&tx_buf[idx], 0, 3);   /* mix level, mix chars, proxy: not supported */
  idx += 3;

  tx_buf[idx++] = 0x90;
  tx_buf[idx++] = 0x00;
  return idx;
}

/* SET PIN POLICY: Admin session required (ADMIN_LOGIN or PIV VERIFY of the admin PIN) */
static uint16_t Handle_SetPinPolicy(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (!IsAdminSessionActive())
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (!s_pin_policy.modifiable)
  {
    tx_buf[0] = (APDU_SW_CONDITIONS_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_CONDITIONS_NOT_SAT & 0xFF;
    return 2;
  }

  if (data == NULL || data_len != PIN_POLICY_SET_LEN)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint8_t min_len = data[0], history = data[1], max_rep = data[2];
  uint8_t numbers = data[3], upper = data[4], lower = data[5], special = data[6];

  if (min_len < 1 || min_len > s_pin_policy.max_len || history > PIN_HISTORY_MAX ||
      max_rep > s_pin_policy.max_len || numbers > PIN_CHARS_MANDATORY ||
      upper > PIN_CHARS_MANDATORY || lower > PIN_CHARS_MANDATORY || special > PIN_CHARS_MANDATORY ||
      (numbers == PIN_CHARS_FORBIDDEN && upper == PIN_CHARS_FORBIDDEN &&
       lower == PIN_CHARS_FORBIDDEN && special == PIN_CHARS_FORBIDDEN))
  {
    printf("[PIN POLICY] SET rejected: invalid values\r\n");
    tx_buf[0] = (APDU_SW_WRONG_DATA >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_DATA & 0xFF;
    return 2;
  }

  s_pin_policy.min_len = min_len;
  s_pin_policy.history_size = history;
  s_pin_policy.max_repeated = max_rep;
  s_pin_policy.numbers = numbers;
  s_pin_policy.upper = upper;
  s_pin_policy.lower = lower;
  s_pin_policy.special = special;
  PersistFile(PIN_POLICY_FILE, &s_pin_policy, sizeof(s_pin_policy));

  printf("[PIN POLICY] Updated: min_len=%u history=%u max_repeated=%u num/up/low/spec=%u/%u/%u/%u\r\n",
         min_len, history, max_rep, numbers, upper, lower, special);
  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

/* GET TOKEN LABEL: readable without login (like PKCS#11 C_GetTokenInfo) */
static uint16_t Handle_GetTokenLabel(uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  uint16_t len = (uint16_t)strlen(s_token_label);
  memcpy(tx_buf, s_token_label, len);
  tx_buf[len++] = 0x90;
  tx_buf[len++] = 0x00;
  return len;
}

/* SET TOKEN LABEL: logged-in session required (Admin, or Client with 2FA completed) */
static uint16_t Handle_SetTokenLabel(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (!IsAdminSessionActive() && !CheckSessionAuthorized())
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (data == NULL || data_len < 1 || data_len > TOKEN_LABEL_MAX_LEN)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  for (uint16_t i = 0; i < data_len; i++)
  {
    if (data[i] < 0x20 || data[i] > 0x7E)
    {
      tx_buf[0] = (APDU_SW_WRONG_DATA >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_WRONG_DATA & 0xFF;
      return 2;
    }
  }

  memset(s_token_label, 0, sizeof(s_token_label));
  memcpy(s_token_label, data, data_len);
  PersistFile(TOKEN_LABEL_FILE, s_token_label, TOKEN_LABEL_MAX_LEN);

  printf("[TOKEN] Label changed to '%s'\r\n", s_token_label);
  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_UserAdd(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (!s_admin_authenticated)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (data == NULL || data_len < 26)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint16_t idx = 0;

  /* 1. Username */
  uint8_t un_len = data[idx++];
  if (idx + un_len > data_len || un_len >= USER_NAME_MAX_LEN) return 2;
  char user_name[USER_NAME_MAX_LEN] = {0};
  memcpy(user_name, &data[idx], un_len);
  idx += un_len;

  /* 2. Designation */
  if (idx >= data_len) return 2;
  uint8_t des_len = data[idx++];
  if (idx + des_len > data_len || des_len >= DESIGNATION_MAX_LEN) return 2;
  char designation[DESIGNATION_MAX_LEN] = {0};
  memcpy(designation, &data[idx], des_len);
  idx += des_len;

  /* 3. Password */
  if (idx >= data_len) return 2;
  uint8_t pw_len = data[idx++];
  if (idx + pw_len > data_len) return 2;
  const uint8_t *pw = &data[idx];
  idx += pw_len;

  /* 4. Validity From (10 chars) */
  if (idx + 10 > data_len) return 2;
  char val_from[VALIDITY_DATE_LEN] = {0};
  memcpy(val_from, &data[idx], 10);
  idx += 10;

  /* 5. Validity To (10 chars) */
  if (idx + 10 > data_len) return 2;
  char val_to[VALIDITY_DATE_LEN] = {0};
  memcpy(val_to, &data[idx], 10);
  idx += 10;

  /* 6. Office */
  if (idx >= data_len) return 2;
  uint8_t off_len = data[idx++];
  if (idx + off_len > data_len || off_len >= OFFICE_MAX_LEN) return 2;
  char office[OFFICE_MAX_LEN] = {0};
  memcpy(office, &data[idx], off_len);
  idx += off_len;

  /* 7. Role */
  if (idx >= data_len) return 2;
  uint8_t role_len = data[idx++];
  if (idx + role_len > data_len || role_len >= ROLE_MAX_LEN) return 2;
  char role[ROLE_MAX_LEN] = {0};
  memcpy(role, &data[idx], role_len);
  idx += role_len;

  /* The built-in Administrator (slot 0) is updated in place: only its password changes.
   * Without this, a "change password" for admin created a second user named admin. */
  if (s_user_db[0].is_active && strcasecmp(s_user_db[0].user_name, user_name) == 0)
  {
    if (pw_len == 0)
    {
      tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
      return 2;
    }
    PinHistory_Push(1, s_user_db[0].password_hash);
    Compute_SHA256(pw, pw_len, s_user_db[0].password_hash);
    s_user_db[0].pin_retries_remaining = PIN_MAX_RETRIES;
    UserDB_Save();
    printf("[USER DB] Administrator password changed\r\n");
    tx_buf[0] = 1;
    tx_buf[1] = 0x90;
    tx_buf[2] = 0x00;
    return 3;
  }

  /* Find existing user to update or find first free slot (slots 1..15) */
  int slot = -1;
  uint8_t is_updating_existing = 0;
  for (int i = 1; i < MAX_USERS; i++)
  {
    if (s_user_db[i].is_active && strcasecmp(s_user_db[i].user_name, user_name) == 0)
    {
      slot = i;
      is_updating_existing = 1;
      break;
    }
  }
  if (slot == -1)
  {
    for (int i = 1; i < MAX_USERS; i++)
    {
      if (!s_user_db[i].is_active)
      {
        slot = i;
        break;
      }
    }
  }

  if (slot == -1)
  {
    tx_buf[0] = (APDU_SW_CONDITIONS_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_CONDITIONS_NOT_SAT & 0xFF;
    return 2;
  }

  uint8_t new_uid = (uint8_t)(slot + 1);

  /* Purge previous remnants ONLY if provisioning a new user into a recycled slot */
  if (!is_updating_existing)
  {
    char clean_dir[40];
    snprintf(clean_dir, sizeof(clean_dir), "/KEYS/U%02u", new_uid);
    DeleteDirectoryFilesAndDir(clean_dir);
    snprintf(clean_dir, sizeof(clean_dir), "/ENCRYPTED/U%02u", new_uid);
    DeleteDirectoryFilesAndDir(clean_dir);
    PinHistory_Clear(new_uid);
  }
  EnsureUserDirs(new_uid);

  s_user_db[slot].user_id = new_uid;
  s_user_db[slot].is_active = 1;
  s_user_db[slot].pin_retries_remaining = PIN_MAX_RETRIES;
  strncpy(s_user_db[slot].user_name, user_name, sizeof(s_user_db[slot].user_name) - 1);
  strncpy(s_user_db[slot].designation, designation, sizeof(s_user_db[slot].designation) - 1);
  Compute_SHA256(pw, pw_len, s_user_db[slot].password_hash);
  strncpy(s_user_db[slot].validity_from, val_from, sizeof(s_user_db[slot].validity_from) - 1);
  strncpy(s_user_db[slot].validity_to, val_to, sizeof(s_user_db[slot].validity_to) - 1);
  strncpy(s_user_db[slot].office, office, sizeof(s_user_db[slot].office) - 1);
  strncpy(s_user_db[slot].role, role, sizeof(s_user_db[slot].role) - 1);
  s_user_db[slot].created_timestamp = HAL_GetTick();

  UserDB_Save();

  printf("[USER DB] Added/Updated user '%s' in slot %d (ID %d)\r\n", user_name, slot, slot + 1);

  tx_buf[0] = (uint8_t)(slot + 1);
  tx_buf[1] = 0x90;
  tx_buf[2] = 0x00;
  return 3;
}

static uint16_t Handle_UserRemove(uint8_t p1, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (!s_admin_authenticated)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  int slot = -1;
  if (p1 > 1 && p1 <= MAX_USERS)
  {
    slot = p1 - 1;
  }
  else if (data != NULL && data_len > 0)
  {
    char search_name[USER_NAME_MAX_LEN] = {0};
    uint8_t len = (data_len < USER_NAME_MAX_LEN) ? data_len : (USER_NAME_MAX_LEN - 1);
    memcpy(search_name, data, len);
    for (int i = 1; i < MAX_USERS; i++)
    {
      if (s_user_db[i].is_active && strcasecmp(s_user_db[i].user_name, search_name) == 0)
      {
        slot = i;
        break;
      }
    }
  }

  if (slot <= 0 || slot >= MAX_USERS || !s_user_db[slot].is_active)
  {
    tx_buf[0] = (APDU_SW_RECORD_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_RECORD_NOT_FOUND & 0xFF;
    return 2;
  }

  uint8_t u_id = (uint8_t)(slot + 1);
  char user_name[USER_NAME_MAX_LEN] = {0};
  strncpy(user_name, s_user_db[slot].user_name, sizeof(user_name) - 1);

  printf("[USER DB] Removing user '%s' (ID %d) and purging all keys, files, and credentials...\r\n",
         user_name, u_id);

  /* 1. Purge keys directory /KEYS/U<id> */
  char purge_path[40];
  snprintf(purge_path, sizeof(purge_path), "/KEYS/U%02u", u_id);
  DeleteDirectoryFilesAndDir(purge_path);

  /* 2. Purge encrypted files directory /ENCRYPTED/U<id> */
  snprintf(purge_path, sizeof(purge_path), "/ENCRYPTED/U%02u", u_id);
  DeleteDirectoryFilesAndDir(purge_path);

  /* 3. Purge FIDO2 credentials associated with this username */
  FIDO_DeleteUserCredentials(user_name);
  PinHistory_Clear(u_id);

  /* 4. Reset user slot in database */
  memset(&s_user_db[slot], 0, sizeof(DongleUser_t));
  s_user_db[slot].user_id = u_id;
  s_user_db[slot].is_active = 0;
  s_user_2fa_completed[slot] = 0;
  if (s_active_user_id == u_id)
  {
    s_active_user_id = 0;
  }

  UserDB_Save();

  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_UserList(uint8_t p1, uint8_t *tx_buf, uint16_t tx_max_len)
{
  uint16_t idx = 0;
  uint8_t count_pos = idx++;
  uint8_t count = 0;
  int start_slot = (p1 > 0) ? (p1 - 1) : 0;
  if (start_slot < 0) start_slot = 0;

  for (int i = start_slot; i < MAX_USERS; i++)
  {
    if (s_user_db[i].is_active)
    {
      DongleUser_t *u = &s_user_db[i];
      uint8_t un_len = (uint8_t)strlen(u->user_name);
      uint8_t des_len = (uint8_t)strlen(u->designation);
      uint8_t off_len = (uint8_t)strlen(u->office);
      uint8_t role_len = (uint8_t)strlen(u->role);

      uint16_t entry_len = 1 + 1 + 1 + un_len + 1 + des_len + 10 + 10 + 1 + off_len + 1 + role_len;
      if (idx + entry_len > tx_max_len - 2)
      {
        break;
      }

      tx_buf[idx++] = u->user_id;
      tx_buf[idx++] = u->is_active;

      tx_buf[idx++] = un_len;
      memcpy(&tx_buf[idx], u->user_name, un_len); idx += un_len;

      tx_buf[idx++] = des_len;
      memcpy(&tx_buf[idx], u->designation, des_len); idx += des_len;

      memcpy(&tx_buf[idx], u->validity_from, 10); idx += 10;
      memcpy(&tx_buf[idx], u->validity_to, 10); idx += 10;

      tx_buf[idx++] = off_len;
      memcpy(&tx_buf[idx], u->office, off_len); idx += off_len;

      tx_buf[idx++] = role_len;
      memcpy(&tx_buf[idx], u->role, role_len); idx += role_len;

      count++;
    }
  }

  tx_buf[count_pos] = count;
  tx_buf[idx++] = 0x90;
  tx_buf[idx++] = 0x00;
  return idx;
}

static uint16_t Handle_UserGet(uint8_t p1, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  int slot = p1 - 1;
  if (slot < 0 || slot >= MAX_USERS || !s_user_db[slot].is_active)
  {
    tx_buf[0] = (APDU_SW_RECORD_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_RECORD_NOT_FOUND & 0xFF;
    return 2;
  }

  DongleUser_t *u = &s_user_db[slot];
  uint16_t idx = 0;
  tx_buf[idx++] = u->user_id;
  tx_buf[idx++] = u->is_active;

  uint8_t un_len = (uint8_t)strlen(u->user_name);
  tx_buf[idx++] = un_len;
  memcpy(&tx_buf[idx], u->user_name, un_len); idx += un_len;

  uint8_t des_len = (uint8_t)strlen(u->designation);
  tx_buf[idx++] = des_len;
  memcpy(&tx_buf[idx], u->designation, des_len); idx += des_len;

  memcpy(&tx_buf[idx], u->validity_from, 10); idx += 10;
  memcpy(&tx_buf[idx], u->validity_to, 10); idx += 10;

  uint8_t off_len = (uint8_t)strlen(u->office);
  tx_buf[idx++] = off_len;
  memcpy(&tx_buf[idx], u->office, off_len); idx += off_len;

  uint8_t role_len = (uint8_t)strlen(u->role);
  tx_buf[idx++] = role_len;
  memcpy(&tx_buf[idx], u->role, role_len); idx += role_len;

  tx_buf[idx++] = 0x90;
  tx_buf[idx++] = 0x00;
  return idx;
}

static uint16_t Handle_UserVerify(uint8_t p1, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  int slot = p1 - 1;
  if (slot < 0 || slot >= MAX_USERS || !s_user_db[slot].is_active)
  {
    tx_buf[0] = (APDU_SW_RECORD_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_RECORD_NOT_FOUND & 0xFF;
    return 2;
  }

  DongleUser_t *u = &s_user_db[slot];
  if (u->pin_retries_remaining == 0)
  {
    tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
    return 2;
  }

  uint8_t hash[32];
  Compute_SHA256(data, data_len, hash);

  if (memcmp(hash, u->password_hash, 32) == 0)
  {
    u->pin_retries_remaining = PIN_MAX_RETRIES;
    s_active_user_id = u->user_id;
    if (u->user_id == 1)
    {
      s_user_2fa_completed[0] = 1; /* Admin is exempt from 2FA */
    }
    else
    {
      s_user_2fa_completed[slot] = 0; /* Client MUST complete 2FA */
    }
    EnsureUserDirs(u->user_id);
    UserDB_Save();
    printf("[USER DB] User '%s' (ID %d) password verified. 2FA completed: %d\r\n",
           u->user_name, u->user_id, s_user_2fa_completed[slot]);
    tx_buf[0] = 0x90;
    tx_buf[1] = 0x00;
    return 2;
  }
  else
  {
    if (u->pin_retries_remaining > 0) u->pin_retries_remaining--;
    UserDB_Save();
    printf("[USER DB] User '%s' auth failed. Retries: %d\r\n", u->user_name, u->pin_retries_remaining);
    if (u->pin_retries_remaining == 0)
    {
      tx_buf[0] = (APDU_SW_AUTH_BLOCKED >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_AUTH_BLOCKED & 0xFF;
      return 2;
    }
    tx_buf[0] = 0x63;
    tx_buf[1] = 0xC0 | (u->pin_retries_remaining & 0x0F);
    return 2;
  }
}

static uint16_t Handle_UserLogout(uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (s_active_user_id > 1 && s_active_user_id <= MAX_USERS)
  {
    s_user_2fa_completed[s_active_user_id - 1] = 0;
  }
  s_active_user_id = s_admin_authenticated ? 1 : 0;
  printf("[USER DB] Active client user session logged out. Active user set to %d.\r\n", s_active_user_id);
  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_UserComplete2FA(const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (s_active_user_id == 0)
  {
    printf("[2FA ERROR] No active user session to complete 2FA!\r\n");
    tx_buf[0] = (APDU_SW_CONDITIONS_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_CONDITIONS_NOT_SAT & 0xFF;
    return 2;
  }

  if (s_active_user_id == 1)
  {
    /* Admin does not require 2FA, acknowledge */
    s_user_2fa_completed[0] = 1;
    tx_buf[0] = 0x90;
    tx_buf[1] = 0x00;
    return 2;
  }

  /* Client user: verify token exists and is valid length */
  if (data == NULL || data_len < 16)
  {
    printf("[2FA ERROR] Invalid 2FA token length: %d\r\n", data_len);
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  int slot = s_active_user_id - 1;
  if (slot >= 0 && slot < MAX_USERS)
  {
    s_user_2fa_completed[slot] = 1;
    printf("[2FA SUCCESS] 2-Factor Authentication completed for User %d ('%s')!\r\n",
           s_active_user_id, s_user_db[slot].user_name);
    tx_buf[0] = 0x90;
    tx_buf[1] = 0x00;
    return 2;
  }

  tx_buf[0] = (APDU_SW_RECORD_NOT_FOUND >> 8) & 0xFF;
  tx_buf[1] = APDU_SW_RECORD_NOT_FOUND & 0xFF;
  return 2;
}

static void DeleteDirectoryFilesAndDir(const char *dir_path)
{
  DIR dir;
  FILINFO fno;
  FRESULT fr = f_opendir(&dir, dir_path);
  if (fr != FR_OK)
  {
    return;
  }

  while (1)
  {
    fr = f_readdir(&dir, &fno);
    if (fr != FR_OK || fno.fname[0] == 0)
    {
      break;
    }
    if (fno.fname[0] == '.')
    {
      continue;
    }
    char item_path[128];
    snprintf(item_path, sizeof(item_path), "%s/%s", dir_path, fno.fname);
    if (fno.fattrib & AM_DIR)
    {
      DeleteDirectoryFilesAndDir(item_path);
    }
    else
    {
      f_unlink(item_path);
      printf("[PURGE] Deleted file '%s'\r\n", item_path);
    }
  }

  f_closedir(&dir);
  f_unlink(dir_path);
  printf("[PURGE] Removed directory '%s'\r\n", dir_path);
}

static uint16_t Handle_FidoListCreds(uint8_t p1, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (p1 == 0xFF)
  {
    tx_buf[0] = FIDO_GetCredentialCount();
    tx_buf[1] = 0x90;
    tx_buf[2] = 0x00;
    return 3;
  }

  FidoCredential_t *cred = FIDO_GetCredentialSlot(p1);
  if (cred == NULL || !cred->is_valid)
  {
    tx_buf[0] = (APDU_SW_RECORD_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_RECORD_NOT_FOUND & 0xFF;
    return 2;
  }

  uint16_t idx = 0;
  /* 1. cred_id (32 bytes) */
  memcpy(&tx_buf[idx], cred->cred_id, 32);
  idx += 32;

  /* 2. pub_key (64 bytes: 32B X + 32B Y) */
  memcpy(&tx_buf[idx], cred->pub_key, 64);
  idx += 64;

  /* 3. sign_count (4 bytes, big endian) */
  tx_buf[idx++] = (uint8_t)((cred->sign_count >> 24) & 0xFF);
  tx_buf[idx++] = (uint8_t)((cred->sign_count >> 16) & 0xFF);
  tx_buf[idx++] = (uint8_t)((cred->sign_count >> 8) & 0xFF);
  tx_buf[idx++] = (uint8_t)(cred->sign_count & 0xFF);

  /* 4. user_id */
  uint8_t uid_len = cred->user_id_len;
  if (uid_len > 32) uid_len = 32;
  tx_buf[idx++] = uid_len;
  memcpy(&tx_buf[idx], cred->user_id, uid_len);
  idx += uid_len;

  /* 5. rp_id */
  uint8_t rp_len = (uint8_t)strlen(cred->rp_id);
  if (rp_len > 64) rp_len = 64;
  tx_buf[idx++] = rp_len;
  memcpy(&tx_buf[idx], cred->rp_id, rp_len);
  idx += rp_len;

  /* Status Word 0x9000 */
  tx_buf[idx++] = 0x90;
  tx_buf[idx++] = 0x00;

  return idx;
}

static uint16_t Handle_FidoDeleteCred(uint8_t p1, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  if (!s_admin_authenticated && s_active_user_id == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  bool success = false;

  if (p1 == 0xFF)
  {
    /* Wipe all credentials on dongle */
    FIDO_DeleteAllCredentials();
    success = true;
  }
  else if (p1 == 0x01)
  {
    /* Delete by Credential ID */
    if (data_len == 32)
    {
      success = FIDO_DeleteCredentialById(data);
    }
    else if (data_len == 64)
    {
      /* Hex string: parse 64 chars into 32 bytes */
      uint8_t raw_cid[32];
      for (int i = 0; i < 32; i++)
      {
        char byte_hex[3] = { (char)data[i*2], (char)data[i*2+1], 0 };
        raw_cid[i] = (uint8_t)strtoul(byte_hex, NULL, 16);
      }
      success = FIDO_DeleteCredentialById(raw_cid);
    }
  }
  else if (p1 == 0x00 && data != NULL && data_len > 0)
  {
    /* Delete by Username string */
    char u_name[USER_NAME_MAX_LEN] = {0};
    uint8_t copy_len = (data_len < USER_NAME_MAX_LEN) ? data_len : (USER_NAME_MAX_LEN - 1);
    memcpy(u_name, data, copy_len);
    FIDO_DeleteUserCredentials(u_name);
    success = true;
  }

  if (success)
  {
    tx_buf[0] = 0x90;
    tx_buf[1] = 0x00;
  }
  else
  {
    tx_buf[0] = (APDU_SW_RECORD_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_RECORD_NOT_FOUND & 0xFF;
  }
  return 2;
}

static void EnsureUserDirs(uint8_t user_id)
{
  if (user_id == 0) return;
  char path[40];

  f_mkdir("/KEYS");
  snprintf(path, sizeof(path), "/KEYS/U%02u", user_id);
  f_mkdir(path);

  f_mkdir("/ENCRYPTED");
  snprintf(path, sizeof(path), "/ENCRYPTED/U%02u", user_id);
  f_mkdir(path);
}

static void EnsureActiveUserDirs(void)
{
  for (int i = 0; i < MAX_USERS; i++)
  {
    if (s_user_db[i].is_active)
    {
      EnsureUserDirs(s_user_db[i].user_id);
    }
  }
}

static void GetUserKeyPath(uint8_t user_id, uint8_t key_id, char *out_path, size_t max_len)
{
  snprintf(out_path, max_len, "/KEYS/U%02u/KEY_%02X.BIN", user_id, key_id);
  if (user_id == 1)
  {
    FILINFO fno;
    if (f_stat(out_path, &fno) != FR_OK)
    {
      char legacy_path[KEY_PATH_MAX_LEN];
      snprintf(legacy_path, sizeof(legacy_path), "/KEYS/KEY_%02X.BIN", key_id);
      if (f_stat(legacy_path, &fno) == FR_OK)
      {
        strncpy(out_path, legacy_path, max_len);
      }
    }
  }
}

static uint16_t Handle_GenerateKey(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  uint8_t key_id = p2;
  uint8_t target_user = GetTargetUserId(p1);
  if (target_user == 0)
  {
    target_user = GetCurrentUserId();
  }

  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (key_id == 0)
  {
    tx_buf[0] = (APDU_SW_INCORRECT_P1P2 >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INCORRECT_P1P2 & 0xFF;
    return 2;
  }

  EnsureUserDirs(target_user);

  FIL file;
  FRESULT fr;
  UINT bytes_written;
  char key_path[KEY_PATH_MAX_LEN];

  snprintf(key_path, sizeof(key_path), "/KEYS/U%02u/KEY_%02X.BIN", target_user, key_id);

  /* Generate 32-byte AES-256 Key */
  Generate_Random_Bytes(s_key_buf, AES_256_KEY_SIZE);

  fr = f_open(&file, key_path, FA_CREATE_ALWAYS | FA_WRITE);
  if (fr != FR_OK)
  {
    printf("[APDU ERROR] Failed to create key file '%s': %d\r\n", key_path, fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  fr = f_write(&file, s_key_buf, AES_256_KEY_SIZE, &bytes_written);
  f_close(&file);

  if (fr != FR_OK || bytes_written != AES_256_KEY_SIZE)
  {
    printf("[APDU ERROR] Failed to write key file: %d\r\n", fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  printf("[APDU SUCCESS] Key 0x%02X generated & stored in '%s' for User %d\r\n", key_id, key_path, target_user);

  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_ImportKey(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  uint8_t key_id = p2;
  uint8_t target_user = GetTargetUserId(p1);
  if (target_user == 0)
  {
    target_user = GetCurrentUserId();
  }

  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (key_id == 0 || data == NULL || data_len != AES_256_KEY_SIZE)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  EnsureUserDirs(target_user);

  FIL file;
  FRESULT fr;
  UINT bytes_written;
  char key_path[KEY_PATH_MAX_LEN];

  snprintf(key_path, sizeof(key_path), "/KEYS/U%02u/KEY_%02X.BIN", target_user, key_id);

  fr = f_open(&file, key_path, FA_CREATE_ALWAYS | FA_WRITE);
  if (fr != FR_OK)
  {
    printf("[APDU ERROR] Failed to open key file for writing: %d\r\n", key_path, fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  fr = f_write(&file, data, AES_256_KEY_SIZE, &bytes_written);
  f_close(&file);

  if (fr != FR_OK || bytes_written != AES_256_KEY_SIZE)
  {
    printf("[APDU ERROR] Failed writing imported key: %d\r\n", fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  printf("[APDU SUCCESS] Key 0x%02X imported & stored in '%s' for User %d\r\n", key_id, key_path, target_user);

  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_ListKeys(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)p1;
  uint8_t target_user = GetTargetUserId(p2);
  if (target_user == 0)
  {
    target_user = GetCurrentUserId();
  }

  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  EnsureUserDirs(target_user);

  DIR dir;
  FILINFO fno;
  FRESULT fr;
  uint16_t count = 0;
  char dir_path[32];

  snprintf(dir_path, sizeof(dir_path), "/KEYS/U%02u", target_user);
  fr = f_opendir(&dir, dir_path);
  if (fr == FR_OK)
  {
    while (1)
    {
      fr = f_readdir(&dir, &fno);
      if (fr != FR_OK || fno.fname[0] == 0) break;
      if (!(fno.fattrib & AM_DIR))
      {
        unsigned int parsed_id = 0;
        if (sscanf(fno.fname, "KEY_%02X.BIN", &parsed_id) == 1)
        {
          if (count + 1 < tx_max_len - 2)
          {
            tx_buf[count++] = (uint8_t)parsed_id;
          }
        }
      }
    }
    f_closedir(&dir);
  }

  /* For admin (U01), also check legacy /KEYS/ if U01 was empty */
  if (target_user == 1 && count == 0)
  {
    if (f_opendir(&dir, "/KEYS") == FR_OK)
    {
      while (1)
      {
        fr = f_readdir(&dir, &fno);
        if (fr != FR_OK || fno.fname[0] == 0) break;
        if (!(fno.fattrib & AM_DIR))
        {
          unsigned int parsed_id = 0;
          if (sscanf(fno.fname, "KEY_%02X.BIN", &parsed_id) == 1)
          {
            if (count + 1 < tx_max_len - 2)
            {
              tx_buf[count++] = (uint8_t)parsed_id;
            }
          }
        }
      }
      f_closedir(&dir);
    }
  }

  printf("[APDU SUCCESS] Found %d key(s) in /KEYS/U%02u\r\n", count, target_user);

  tx_buf[count++] = 0x90;
  tx_buf[count++] = 0x00;
  return count;
}

static uint16_t Handle_DeleteKey(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  uint8_t key_id = p2;
  uint8_t target_user = GetTargetUserId(p1);
  if (target_user == 0)
  {
    target_user = GetCurrentUserId();
  }

  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  FRESULT fr;
  char key_path[KEY_PATH_MAX_LEN];

  if (key_id == 0)
  {
    tx_buf[0] = (APDU_SW_INCORRECT_P1P2 >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INCORRECT_P1P2 & 0xFF;
    return 2;
  }

  GetUserKeyPath(target_user, key_id, key_path, sizeof(key_path));

  fr = f_unlink(key_path);
  if (fr == FR_NO_FILE || fr == FR_NO_PATH)
  {
    tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
    return 2;
  }
  else if (fr != FR_OK)
  {
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  printf("[APDU SUCCESS] Key 0x%02X deleted for User %d\r\n", key_id, target_user);

  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_Encrypt(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  uint8_t key_id = p1;
  uint8_t target_user = GetTargetUserId(p2);
  if (target_user == 0)
  {
    target_user = GetCurrentUserId();
  }

  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  FIL file;
  FRESULT fr;
  UINT bytes_read;
  char key_path[KEY_PATH_MAX_LEN];

  /* Data must contain 16-byte IV + Plaintext (multiple of 16 bytes) */
  if (key_id == 0 || data == NULL || data_len < 32 || ((data_len - 16) % 16 != 0))
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint16_t payload_len = data_len - 16;
  if (payload_len + 2 > tx_max_len)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  GetUserKeyPath(target_user, key_id, key_path, sizeof(key_path));

  /* Read 32-byte key from FatFs */
  fr = f_open(&file, key_path, FA_READ);
  if (fr != FR_OK)
  {
    printf("[APDU ERROR] Key 0x%02X not found on SD card for User %d!\r\n", key_id, target_user);
    tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
    return 2;
  }

  fr = f_read(&file, s_key_buf, AES_256_KEY_SIZE, &bytes_read);
  f_close(&file);

  if (fr != FR_OK || bytes_read != AES_256_KEY_SIZE)
  {
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  /* Copy IV and Plaintext into aligned buffers */
  memcpy(s_iv_buf, data, 16);
  memcpy(s_crypto_in_buf, data + 16, payload_len);

  /* Configure CRYP Peripheral for AES-256-CBC */
  hcryp.Init.DataType = CRYP_DATATYPE_8B;
  hcryp.Init.KeySize = CRYP_KEYSIZE_256B;
  hcryp.Init.pKey = (uint32_t *)s_key_buf;
  hcryp.Init.pInitVect = (uint32_t *)s_iv_buf;
  hcryp.Init.Algorithm = CRYP_AES_CBC;
  hcryp.Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;

  if (HAL_CRYP_Init(&hcryp) != HAL_OK)
  {
    printf("[APDU ERROR] HAL_CRYP_Init failed!\r\n");
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  if (HAL_CRYP_Encrypt(&hcryp, (uint32_t *)s_crypto_in_buf, payload_len, (uint32_t *)s_crypto_out_buf, 1000) != HAL_OK)
  {
    printf("[APDU ERROR] HAL_CRYP_Encrypt failed!\r\n");
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  /* Copy Ciphertext into response buffer */
  memcpy(tx_buf, s_crypto_out_buf, payload_len);
  tx_buf[payload_len]     = 0x90;
  tx_buf[payload_len + 1] = 0x00;

  printf("[APDU SUCCESS] Encrypted %d bytes with Key 0x%02X for User %d\r\n", payload_len, key_id, target_user);
  return payload_len + 2;
}

static uint16_t Handle_Decrypt(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  uint8_t key_id = p1;
  uint8_t target_user = GetTargetUserId(p2);
  if (target_user == 0)
  {
    target_user = GetCurrentUserId();
  }

  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  FIL file;
  FRESULT fr;
  UINT bytes_read;
  char key_path[KEY_PATH_MAX_LEN];

  /* Data must contain 16-byte IV + Ciphertext (multiple of 16 bytes) */
  if (key_id == 0 || data == NULL || data_len < 32 || ((data_len - 16) % 16 != 0))
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint16_t payload_len = data_len - 16;
  if (payload_len + 2 > tx_max_len)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  GetUserKeyPath(target_user, key_id, key_path, sizeof(key_path));

  /* Read 32-byte key from FatFs */
  fr = f_open(&file, key_path, FA_READ);
  if (fr != FR_OK)
  {
    printf("[APDU ERROR] Key 0x%02X not found on SD card for User %d!\r\n", key_id, target_user);
    tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
    return 2;
  }

  fr = f_read(&file, s_key_buf, AES_256_KEY_SIZE, &bytes_read);
  f_close(&file);

  if (fr != FR_OK || bytes_read != AES_256_KEY_SIZE)
  {
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  /* Copy IV and Ciphertext into aligned buffers */
  memcpy(s_iv_buf, data, 16);
  memcpy(s_crypto_in_buf, data + 16, payload_len);

  /* Configure CRYP Peripheral for AES-256-CBC */
  hcryp.Init.DataType = CRYP_DATATYPE_8B;
  hcryp.Init.KeySize = CRYP_KEYSIZE_256B;
  hcryp.Init.pKey = (uint32_t *)s_key_buf;
  hcryp.Init.pInitVect = (uint32_t *)s_iv_buf;
  hcryp.Init.Algorithm = CRYP_AES_CBC;
  hcryp.Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;

  if (HAL_CRYP_Init(&hcryp) != HAL_OK)
  {
    printf("[APDU ERROR] HAL_CRYP_Init failed!\r\n");
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  if (HAL_CRYP_Decrypt(&hcryp, (uint32_t *)s_crypto_in_buf, payload_len, (uint32_t *)s_crypto_out_buf, 1000) != HAL_OK)
  {
    printf("[APDU ERROR] HAL_CRYP_Decrypt failed!\r\n");
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  /* Copy Plaintext into response buffer */
  memcpy(tx_buf, s_crypto_out_buf, payload_len);
  tx_buf[payload_len]     = 0x90;
  tx_buf[payload_len + 1] = 0x00;

  printf("[APDU SUCCESS] Decrypted %d bytes with Key 0x%02X for User %d\r\n", payload_len, key_id, target_user);
  return payload_len + 2;
}

static uint16_t Handle_ListFiles(uint8_t p1, uint8_t p2, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)p1;
  uint8_t target_user = GetTargetUserId(p2);
  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  EnsureUserDirs(target_user);

  char enc_dir[40];
  snprintf(enc_dir, sizeof(enc_dir), "/ENCRYPTED/U%02u", target_user);

  DIR dir;
  FILINFO fno;
  FRESULT fr;
  uint16_t idx = 0;

  fr = f_opendir(&dir, enc_dir);
  if (fr != FR_OK)
  {
    f_mkdir(enc_dir);
    fr = f_opendir(&dir, enc_dir);
  }

  if (fr != FR_OK)
  {
    printf("[APDU ERROR] Failed opening %s directory: %d\r\n", enc_dir, fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  while (1)
  {
    fr = f_readdir(&dir, &fno);
    if (fr != FR_OK || fno.fname[0] == 0)
    {
      break;
    }

    if (!(fno.fattrib & AM_DIR))
    {
      uint8_t fn_len = (uint8_t)strlen(fno.fname);
      if (idx + 1 + fn_len + 4 <= tx_max_len - 2)
      {
        tx_buf[idx++] = fn_len;
        memcpy(&tx_buf[idx], fno.fname, fn_len);
        idx += fn_len;

        uint32_t size = (uint32_t)fno.fsize;
        tx_buf[idx++] = (uint8_t)((size >> 24) & 0xFF);
        tx_buf[idx++] = (uint8_t)((size >> 16) & 0xFF);
        tx_buf[idx++] = (uint8_t)((size >> 8) & 0xFF);
        tx_buf[idx++] = (uint8_t)(size & 0xFF);
      }
    }
  }

  f_closedir(&dir);
  printf("[APDU SUCCESS] Listed files in %s for User %d\r\n", enc_dir, target_user);

  tx_buf[idx++] = 0x90;
  tx_buf[idx++] = 0x00;
  return idx;
}

static uint16_t Handle_WriteFileChunk(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)tx_max_len;
  FIL file;
  FRESULT fr;
  UINT bytes_written = 0;
  char full_path[128];

  uint8_t target_user = GetTargetUserId(p2);
  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (data == NULL || data_len < 2)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint8_t fn_len = data[0];
  if (fn_len == 0 || fn_len > 64 || data_len < 1 + fn_len)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  char fname[65];
  memcpy(fname, &data[1], fn_len);
  fname[fn_len] = '\0';

  EnsureUserDirs(target_user);
  snprintf(full_path, sizeof(full_path), "/ENCRYPTED/U%02u/%s", target_user, fname);

  const uint8_t *payload = &data[1 + fn_len];
  uint16_t payload_len = data_len - 1 - fn_len;

  BYTE mode = (p1 == 0x00) ? (FA_CREATE_ALWAYS | FA_WRITE) : (FA_OPEN_APPEND | FA_WRITE);
  fr = f_open(&file, full_path, mode);
  if (fr != FR_OK)
  {
    printf("[APDU ERROR] Failed f_open '%s' mode %d: %d\r\n", full_path, mode, fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  if (payload_len > 0)
  {
    fr = f_write(&file, payload, payload_len, &bytes_written);
  }
  f_close(&file);

  if (fr != FR_OK || bytes_written != payload_len)
  {
    printf("[APDU ERROR] Failed f_write payload_len %d: %d\r\n", payload_len, fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  printf("[APDU SUCCESS] Wrote chunk %d bytes to '%s' (User %d)\r\n", payload_len, fname, target_user);

  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_ReadFileChunk(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)p1;
  FIL file;
  FRESULT fr;
  UINT bytes_read = 0;
  char full_path[128];

  uint8_t target_user = GetTargetUserId(p2);
  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (data == NULL || data_len < 7)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint8_t fn_len = data[0];
  if (fn_len == 0 || fn_len > 64 || data_len < 1 + fn_len + 6)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  char fname[65];
  memcpy(fname, &data[1], fn_len);
  fname[fn_len] = '\0';

  snprintf(full_path, sizeof(full_path), "/ENCRYPTED/U%02u/%s", target_user, fname);

  const uint8_t *param_ptr = &data[1 + fn_len];
  uint32_t offset = ((uint32_t)param_ptr[0] << 24) | ((uint32_t)param_ptr[1] << 16) |
                    ((uint32_t)param_ptr[2] << 8)  | (uint32_t)param_ptr[3];
  uint16_t req_len = ((uint16_t)param_ptr[4] << 8) | (uint16_t)param_ptr[5];

  if (req_len + 2 > tx_max_len)
  {
    req_len = tx_max_len - 2;
  }

  fr = f_open(&file, full_path, FA_READ);
  if (fr != FR_OK)
  {
    printf("[APDU ERROR] File '%s' not found: %d\r\n", full_path, fr);
    tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
    return 2;
  }

  fr = f_lseek(&file, offset);
  if (fr == FR_OK)
  {
    fr = f_read(&file, tx_buf, req_len, &bytes_read);
  }
  f_close(&file);

  if (fr != FR_OK)
  {
    printf("[APDU ERROR] Read failed at offset %lu: %d\r\n", (unsigned long)offset, fr);
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  printf("[APDU SUCCESS] Read %d bytes from '%s' offset %lu (User %d)\r\n", bytes_read, fname, (unsigned long)offset, target_user);

  tx_buf[bytes_read]     = 0x90;
  tx_buf[bytes_read + 1] = 0x00;
  return bytes_read + 2;
}

static uint16_t Handle_DeleteFile(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  (void)p1;
  (void)tx_max_len;
  FRESULT fr;
  char full_path[128];

  uint8_t target_user = GetTargetUserId(p2);
  if (target_user == 0)
  {
    tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
    return 2;
  }

  if (data == NULL || data_len < 2)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  uint8_t fn_len = data[0];
  if (fn_len == 0 || fn_len > 64 || data_len < 1 + fn_len)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  char fname[65];
  memcpy(fname, &data[1], fn_len);
  fname[fn_len] = '\0';

  snprintf(full_path, sizeof(full_path), "/ENCRYPTED/U%02u/%s", target_user, fname);

  fr = f_unlink(full_path);
  if (fr == FR_NO_FILE || fr == FR_NO_PATH)
  {
    tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
    return 2;
  }
  else if (fr != FR_OK)
  {
    tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
    return 2;
  }

  printf("[APDU SUCCESS] Deleted file '%s' (User %d)\r\n", fname, target_user);

  tx_buf[0] = 0x90;
  tx_buf[1] = 0x00;
  return 2;
}

static uint16_t Handle_ComputeHash(uint8_t p1, uint8_t p2, const uint8_t *data, uint16_t data_len, uint8_t *tx_buf, uint16_t tx_max_len)
{
  if (tx_max_len < 34)
  {
    tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
    tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
    return 2;
  }

  if (p1 == 0x00)
  {
    /* P1 = 0x00: Calculate hardware SHA-256 for a MicroSD file on-board */
    uint8_t target_user = GetTargetUserId(p2);
    if (target_user == 0)
    {
      tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
      return 2;
    }

    if (data == NULL || data_len < 2)
    {
      tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
      return 2;
    }

    uint8_t fn_len = data[0];
    if (fn_len == 0 || fn_len > 64 || data_len < 1 + fn_len)
    {
      tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
      return 2;
    }

    char fname[65];
    memcpy(fname, &data[1], fn_len);
    fname[fn_len] = '\0';

    char full_path[128];
    snprintf(full_path, sizeof(full_path), "/ENCRYPTED/U%02u/%s", target_user, fname);

    FIL file;
    FRESULT fr = f_open(&file, full_path, FA_READ);
    if (fr != FR_OK)
    {
      printf("[APDU ERROR] File '%s' not found for hashing: %d\r\n", full_path, fr);
      tx_buf[0] = (APDU_SW_FILE_NOT_FOUND >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_FILE_NOT_FOUND & 0xFF;
      return 2;
    }

    UINT bytes_read = 0;
    fr = f_read(&file, s_crypto_in_buf, sizeof(s_crypto_in_buf), &bytes_read);
    f_close(&file);

    if (fr != FR_OK)
    {
      tx_buf[0] = (APDU_SW_INTERNAL_ERROR >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_INTERNAL_ERROR & 0xFF;
      return 2;
    }

    Compute_SHA256(s_crypto_in_buf, (uint16_t)bytes_read, tx_buf);
    tx_buf[32] = 0x90;
    tx_buf[33] = 0x00;
    printf("[APDU SUCCESS] Computed hardware SHA-256 for file '%s' (%u bytes, User %d)\r\n", fname, (unsigned int)bytes_read, target_user);
    return 34;
  }
  else if (p1 == 0x01)
  {
    /* P1 = 0x01: Compute SHA-256 for raw payload data sent over APDU */
    if (!CheckSessionAuthorized())
    {
      tx_buf[0] = (APDU_SW_SECURITY_NOT_SAT >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_SECURITY_NOT_SAT & 0xFF;
      return 2;
    }

    if (data == NULL || data_len == 0)
    {
      tx_buf[0] = (APDU_SW_WRONG_LENGTH >> 8) & 0xFF;
      tx_buf[1] = APDU_SW_WRONG_LENGTH & 0xFF;
      return 2;
    }

    Compute_SHA256(data, data_len, tx_buf);
    tx_buf[32] = 0x90;
    tx_buf[33] = 0x00;
    printf("[APDU SUCCESS] Computed hardware SHA-256 for raw payload (%u bytes)\r\n", (unsigned int)data_len);
    return 34;
  }

  tx_buf[0] = (APDU_SW_INCORRECT_P1P2 >> 8) & 0xFF;
  tx_buf[1] = APDU_SW_INCORRECT_P1P2 & 0xFF;
  return 2;
}
