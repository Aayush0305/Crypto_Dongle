/**
  ******************************************************************************
  * @file    ctaphid.h
  * @brief   FIDO Alliance CTAPHID (FIDO2 / WebAuthn) Protocol Handler.
  ******************************************************************************
  */

#ifndef __CTAPHID_H
#define __CTAPHID_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CTAPHID_REPORT_SIZE        64U
#define CTAPHID_BROADCAST_CID      0xFFFFFFFFU

/* CTAPHID Commands (Bit 7 must be set) */
#define CTAPHID_CMD_PING           0x81U
#define CTAPHID_CMD_MSG            0x83U
#define CTAPHID_CMD_LOCK           0x84U
#define CTAPHID_CMD_INIT           0x86U
#define CTAPHID_CMD_WINK           0x88U
#define CTAPHID_CMD_CBOR           0x90U
#define CTAPHID_CMD_CANCEL         0x91U
#define CTAPHID_CMD_KEEPALIVE      0xBBU   /* (0x80 | 0x3B) */
#define CTAPHID_CMD_ERROR          0xBFU

/* CTAPHID Keepalive Status */
#define CTAPHID_STATUS_PROCESSING  0x01U
#define CTAPHID_STATUS_UPNEEDED    0x02U

/* CTAPHID Error Codes */
#define CTAP1_ERR_SUCCESS          0x00U
#define CTAP1_ERR_INVALID_COMMAND  0x01U
#define CTAP1_ERR_INVALID_PARAMETER 0x02U
#define CTAP1_ERR_INVALID_LENGTH   0x03U
#define CTAP1_ERR_INVALID_SEQ      0x04U
#define CTAP1_ERR_TIMEOUT          0x05U
#define CTAP1_ERR_CHANNEL_BUSY     0x06U
#define CTAP1_ERR_LOCK_REQUIRED    0x0AU
#define CTAP1_ERR_INVALID_CHANNEL  0x0BU
#define CTAP1_ERR_OTHER            0x7FU

/* CTAP2 Error Codes */
#define CTAP2_ERR_USER_ACTION_TIMEOUT 0x27U
#define CTAP2_ERR_OPERATION_PENDING   0x2AU
#define CTAP2_ERR_NO_CREDENTIALS      0x2EU

/* CTAP2 Commands */
#define CTAP2_CMD_MAKE_CREDENTIAL  0x01U
#define CTAP2_CMD_GET_ASSERTION    0x02U
#define CTAP2_CMD_GET_INFO         0x04U
#define CTAP2_CMD_RESET            0x06U

/* Capabilities */
#define CTAPHID_CAPFLAG_WINK       0x01U
#define CTAPHID_CAPFLAG_CBOR       0x04U
#define CTAPHID_CAPFLAG_NMSG       0x08U

#define MAX_FIDO_CREDENTIALS       16U

/* Credential Record stored on MicroSD (/FIDO/CREDENTIALS.DAT) */
typedef struct {
  uint8_t  is_valid;
  uint8_t  cred_id[32];
  uint8_t  priv_key[32];
  uint8_t  pub_key[64];
  char     rp_id[64];
  uint32_t sign_count;
  uint8_t  user_id[32];
  uint8_t  user_id_len;
} FidoCredential_t;

/* Exported Functions */
void CTAPHID_Init(void);
void FIDO_LoadCredentials(void);
void CTAPHID_ProcessPacket(const uint8_t *in_packet, uint8_t *out_packet, uint16_t *out_len);
bool CTAPHID_HasPendingResponse(void);
void CTAPHID_GetNextResponsePacket(uint8_t *out_packet);
void CTAPHID_Task(void);
void CTAPHID_ButtonCallback(void);
FidoCredential_t *FIDO_GetCredentialSlot(uint8_t slot);
uint8_t FIDO_GetCredentialCount(void);
void FIDO_DeleteUserCredentials(const char *username);
bool FIDO_DeleteCredentialById(const uint8_t *cred_id);
void FIDO_DeleteAllCredentials(void);

#ifdef __cplusplus
}
#endif

#endif /* __CTAPHID_H */
