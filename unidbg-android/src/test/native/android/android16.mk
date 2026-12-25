LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := android16
LOCAL_SRC_FILES := android16.cpp
LOCAL_CFLAGS := -fno-emulated-tls -Wall -Werror
LOCAL_CPPFLAGS := -fexceptions -std=c++17
LOCAL_LDLIBS := -llog -lz -ldl
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)
