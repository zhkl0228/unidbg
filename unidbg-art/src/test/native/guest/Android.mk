LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := crypto
LOCAL_SRC_FILES := crypto.c
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := guest
LOCAL_SRC_FILES := guest.c
LOCAL_SHARED_LIBRARIES := crypto
LOCAL_LDLIBS := -ldl
include $(BUILD_SHARED_LIBRARY)
