LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := network
LOCAL_SRC_FILES := network.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDLIBS := -ldl
include $(BUILD_SHARED_LIBRARY)
