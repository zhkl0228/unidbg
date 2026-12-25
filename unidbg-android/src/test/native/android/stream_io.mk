LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := stream_io
LOCAL_SRC_FILES := stream_io.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)
