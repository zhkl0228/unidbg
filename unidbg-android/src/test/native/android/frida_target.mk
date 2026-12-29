LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := frida_target
LOCAL_SRC_FILES := frida_target.c
include $(BUILD_SHARED_LIBRARY)
