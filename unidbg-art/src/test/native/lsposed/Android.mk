LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := hooks
LOCAL_SRC_FILES := hooks.c
LOCAL_LDLIBS := -ldl
include $(BUILD_SHARED_LIBRARY)
