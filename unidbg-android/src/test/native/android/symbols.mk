LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := symbols
LOCAL_SRC_FILES := symbols.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_ALLOW_UNDEFINED_SYMBOLS := true
LOCAL_LDFLAGS += -Wl,--hash-style=both
LOCAL_LDLIBS := -ldl
include $(BUILD_SHARED_LIBRARY)
