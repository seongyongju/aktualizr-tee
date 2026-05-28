# TA binary filename must equal the UUID string (no braces, lowercase hex).
BINARY = a6f79d6e-1b2c-4f8a-9bc3-d1e5f2a87b4c

SRCS += aktualizr_ta.c
SRCS += aktualizr_ta_provision.c
SRCS += aktualizr_ta_sign.c
SRCS += aktualizr_ta_tls.c

# 4 = DMSG visible; set to 0 for production
CFG_TEE_TA_LOG_LEVEL ?= 4

include $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk
