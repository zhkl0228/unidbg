LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := app
LOCAL_SRC_FILES := app.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := app_program
LOCAL_SRC_FILES := app.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := app_fixed_program
LOCAL_SRC_FILES := app.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_CFLAGS := -DPROGRAM=\"app_fixed_program\"
LOCAL_LDFLAGS := -no-pie
include $(BUILD_EXECUTABLE)
