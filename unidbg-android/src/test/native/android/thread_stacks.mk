LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := thread_stacks
LOCAL_SRC_FILES := thread_stacks.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)
