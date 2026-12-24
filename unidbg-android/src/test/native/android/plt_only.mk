LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := plt_only
LOCAL_SRC_FILES := plt_only.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_CFLAGS += -fno-builtin
LOCAL_LDFLAGS += -nostdlib
LOCAL_LDLIBS := -lc
include $(BUILD_SHARED_LIBRARY)
