LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := installed_app
LOCAL_SRC_FILES := installed_app.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDLIBS := -ldl
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := init_steps
LOCAL_SRC_FILES := init_steps.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDFLAGS := -Wl,-z,norelro
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := symbol_versions
LOCAL_SRC_FILES := symbol_versions.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDFLAGS := -Wl,--version-script=$(LOCAL_PATH)/symbol_versions.map
include $(BUILD_SHARED_LIBRARY)
