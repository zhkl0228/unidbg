LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := thread_tracing
LOCAL_SRC_FILES := thread_tracing.c
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := linker
LOCAL_SRC_FILES := linker.c
LOCAL_LDLIBS := -ldl
LOCAL_ALLOW_UNDEFINED_SYMBOLS := true
include $(BUILD_SHARED_LIBRARY)
