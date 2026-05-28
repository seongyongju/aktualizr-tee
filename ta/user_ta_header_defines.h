#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include "aktualizr_ta.h"

#define TA_UUID         TA_AKTUALIZR_UUID
#define TA_FLAGS        TA_FLAG_EXEC_DDR
#define TA_STACK_SIZE   (4 * 1024)
#define TA_DATA_SIZE    (64 * 1024)

#define TA_DESCRIPTION  "Aktualizr TEE: ECU key management and Uptane manifest signing"
#define TA_VERSION      "0.2.0"

#endif /* USER_TA_HEADER_DEFINES_H */
