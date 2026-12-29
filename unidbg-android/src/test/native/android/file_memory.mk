LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := file_memory
LOCAL_SRC_FILES := file_memory.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)
