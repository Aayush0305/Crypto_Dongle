/**
  ******************************************************************************
  * @file           : apdu_protocol.h
  * @brief          : Header for PKCS#11 / APDU protocol processing engine.
  ******************************************************************************
  */

#ifndef __APDU_PROTOCOL_H__
#define __APDU_PROTOCOL_H__

#ifdef __cplusplus
extern "C" {
#endif

/* Includes ------------------------------------------------------------------*/
#include "main.h"
#include "fatfs.h"
#include "cryp.h"

/* APDU Classes --------------------------------------------------------------*/
#define APDU_CLA_ISO7816            0x00
#define APDU_CLA_PROPRIETARY        0x80

/* APDU Instructions (INS) ---------------------------------------------------*/
#define APDU_INS_SELECT             0xA4
#define APDU_INS_GENERATE_KEY       0x40
#define APDU_INS_IMPORT_KEY         0x42
#define APDU_INS_LIST_KEYS          0x44
#define APDU_INS_DELETE_KEY         0x4E
#define APDU_INS_ENCRYPT_DATA       0x50
#define APDU_INS_DECRYPT_DATA       0x52
#define APDU_INS_LIST_FILES         0x60
#define APDU_INS_WRITE_FILE_CHUNK   0x62
#define APDU_INS_READ_FILE_CHUNK    0x64
#define APDU_INS_DELETE_FILE        0x66
#define APDU_INS_COMPUTE_HASH       0x68

/* NIST SP 800-73 PIV Smart Card Instructions (CLA = 0x00) -------------------*/
#define APDU_INS_PIV_VERIFY         0x20
#define APDU_INS_PIV_CHANGE_REF     0x24
#define APDU_INS_PIV_RESET_RETRY    0x2C
#define APDU_INS_GET_CHALLENGE      0x84  /* ISO 7816-4 GET CHALLENGE (unlock challenge) */
#define APDU_INS_PIV_GENERAL_AUTH   0x87
#define APDU_INS_PIV_GET_DATA       0xCB
#define APDU_INS_PIV_PUT_DATA       0xDB
#define APDU_INS_PIV_GEN_ASYM_KEY   0x47

/* Admin & Multi-User Management Instructions (CLA = 0x80) -------------------*/
#define APDU_INS_ADMIN_LOGIN        0x20
#define APDU_INS_ADMIN_LOGOUT       0x21
#define APDU_INS_USER_ADD           0x22
#define APDU_INS_USER_REMOVE        0x23
#define APDU_INS_USER_LIST          0x24
#define APDU_INS_USER_GET           0x25
#define APDU_INS_USER_VERIFY        0x26
#define APDU_INS_USER_LOGOUT        0x27
#define APDU_INS_USER_COMPLETE_2FA  0x28
#define APDU_INS_FIDO_LIST_CREDS    0x29
#define APDU_INS_FIDO_DELETE_CRED   0x2A
#define APDU_INS_GET_PIN_POLICY     0x30
#define APDU_INS_SET_PIN_POLICY     0x31
#define APDU_INS_GET_TOKEN_LABEL    0x32
#define APDU_INS_SET_TOKEN_LABEL    0x33

/* PIV Data Object Tags ------------------------------------------------------*/
#define PIV_TAG_DISCOVERY           0x7E
#define PIV_TAG_CHUID               0x5FC102
#define PIV_TAG_CERT_PIV_AUTH       0x5FC105
#define PIV_TAG_CCC                 0x5FC107
#define PIV_TAG_PRINTED_INFO        0x5FC108

/* APDU Key Types ------------------------------------------------------------*/
#define APDU_KEYTYPE_AES256         0x01

/* APDU Cryptographic Algorithms ---------------------------------------------*/
#define APDU_ALGO_AES256_CBC        0x01

/* APDU Response Status Words (SW1 SW2) --------------------------------------*/
#define APDU_SW_OK                  0x9000
#define APDU_SW_AUTH_FAILED_3       0x63C3
#define APDU_SW_AUTH_FAILED_2       0x63C2
#define APDU_SW_AUTH_FAILED_1       0x63C1
#define APDU_SW_WRONG_LENGTH        0x6700
#define APDU_SW_SECURITY_NOT_SAT    0x6982
#define APDU_SW_AUTH_BLOCKED        0x6983
#define APDU_SW_DATA_INVALID        0x6984
#define APDU_SW_CONDITIONS_NOT_SAT  0x6985
#define APDU_SW_WRONG_DATA          0x6A80
#define APDU_SW_FILE_NOT_FOUND      0x6A82
#define APDU_SW_RECORD_NOT_FOUND    0x6A83
#define APDU_SW_INCORRECT_P1P2      0x6A86
#define APDU_SW_INS_NOT_SUPPORTED   0x6D00
#define APDU_SW_CLA_NOT_SUPPORTED   0x6E00
#define APDU_SW_INTERNAL_ERROR      0x6F00

/* Multi-User Constants ------------------------------------------------------*/
#define MAX_USERS                   16
#define USER_NAME_MAX_LEN           32
#define DESIGNATION_MAX_LEN         32
#define PASSWORD_HASH_LEN           32
#define VALIDITY_DATE_LEN           12
#define OFFICE_MAX_LEN              32
#define ROLE_MAX_LEN                16
#define PIN_MAX_RETRIES             3     /* PIN tries before the user is blocked (VERIFY returns 63Cx) */

/* PIN Policy ----------------------------------------------------------------*/
#define PIN_POLICY_MAX_LEN          29    /* Fixed maximum PIN length (not modifiable) */
#define PIN_HISTORY_MAX             10    /* Maximum PIN history size */
#define PIN_POLICY_OWNER_ADMIN      0     /* Policy settable by Admin (PKCS#11 CKU_SO) */
#define PIN_POLICY_OWNER_USER       1     /* Policy settable by User (PKCS#11 CKU_USER) */
#define PIN_CHARS_PERMITTED         0
#define PIN_CHARS_FORBIDDEN         1
#define PIN_CHARS_MANDATORY         2
/* GET_PIN_POLICY response (19 bytes):
 *   [modifiable][owner][min_age(2)][max_age(2)][warn_period(2)][min_len][max_len]
 *   [history_size][max_repeated][numbers][upper][lower][special][mix_level][mix_chars][proxy]
 *   Ages / warn period / mix / proxy are always 0 (not supported: no real-time clock).
 * SET_PIN_POLICY data (7 bytes, Admin session required):
 *   [min_len][history_size][max_repeated][numbers][upper][lower][special] */
#define PIN_POLICY_GET_LEN          19
#define PIN_POLICY_SET_LEN          7

/* Token Label (PKCS#11 token name, printable ASCII) ---------------------------*/
#define TOKEN_LABEL_MAX_LEN         32

/* PIN Unlock (challenge-response, replaces eToken ETC_UnlockGetChallenge / ETC_UnlockComplete)
 *   GET CHALLENGE (00 84): 8 random bytes, single use.
 *   RESET RETRY COUNTER (00 2C P1 80): data = response(8) || new PIN (optionally 0xFF padded)
 *     response = first 8 bytes of SHA-256( SHA-256(admin password) || challenge )
 *     P1 = target user id (1..16), 0 = current PIV PIN user.
 *   A wrong response consumes an Admin PIN retry. */
#define UNLOCK_CHALLENGE_LEN        8

/* User Record Data Structure */
typedef struct {
  uint8_t  user_id;                           /* 1 to MAX_USERS */
  uint8_t  is_active;                         /* 1 = Active, 0 = Inactive / Free slot */
  uint8_t  pin_retries_remaining;             /* Remaining PIN attempts */
  char     user_name[USER_NAME_MAX_LEN];      /* Username string */
  char     designation[DESIGNATION_MAX_LEN];  /* Job Title / Designation */
  uint8_t  password_hash[PASSWORD_HASH_LEN];  /* SHA-256 password hash */
  char     validity_from[VALIDITY_DATE_LEN];  /* "YYYY-MM-DD" */
  char     validity_to[VALIDITY_DATE_LEN];    /* "YYYY-MM-DD" */
  char     office[OFFICE_MAX_LEN];            /* Office / Location */
  char     role[ROLE_MAX_LEN];                /* "Admin", "Operator", "User", "Auditor" */
  uint32_t created_timestamp;                 /* Record creation timestamp */
} DongleUser_t;

/* Constants -----------------------------------------------------------------*/
#define AES_256_KEY_SIZE            32
#define AES_BLOCK_SIZE              16

/* Exported Functions --------------------------------------------------------*/
void APDU_Init(void);
void APDU_ResetSession(void);
uint16_t APDU_ProcessFrame(const uint8_t *rx_buf, uint16_t rx_len, uint8_t *tx_buf, uint16_t tx_max_len);

/* User Management Functions */
void UserDB_Init(void);
uint8_t UserDB_IsAdminAuthenticated(void);
void UserDB_SetAdminAuthenticated(uint8_t auth);
uint8_t UserDB_GetActiveUserId(void);
DongleUser_t *UserDB_GetActiveUser(void);
void Compute_SHA256(const uint8_t *data, uint16_t len, uint8_t *hash_out);
void Generate_Random_Bytes(uint8_t *output, uint16_t len);
uint8_t UserDB_Is2FACompleted(uint8_t user_id);
void UserDB_Set2FACompleted(uint8_t user_id, uint8_t completed);

#ifdef __cplusplus
}
#endif

#endif /* __APDU_PROTOCOL_H__ */
