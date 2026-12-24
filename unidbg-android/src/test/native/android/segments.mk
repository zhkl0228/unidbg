LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := segments
LOCAL_SRC_FILES := segments.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDFLAGS += -nostdlib -Wl,-T,$(LOCAL_PATH)/segments.ld -Wl,--hash-style=both
include $(BUILD_SHARED_LIBRARY)
