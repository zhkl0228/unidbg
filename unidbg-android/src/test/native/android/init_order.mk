LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := init_needed
LOCAL_SRC_FILES := init_needed.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_ALLOW_UNDEFINED_SYMBOLS := true
LOCAL_LDFLAGS += -Wl,--hash-style=both
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := init_order
LOCAL_SRC_FILES := init_order.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_SHARED_LIBRARIES := init_needed
LOCAL_ALLOW_UNDEFINED_SYMBOLS := true
LOCAL_LDFLAGS += -Wl,--hash-style=both
include $(BUILD_SHARED_LIBRARY)
