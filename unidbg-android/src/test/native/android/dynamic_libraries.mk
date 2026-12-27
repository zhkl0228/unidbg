LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := dynamic_libraries
LOCAL_SRC_FILES := dynamic_libraries.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDLIBS := -ldl
LOCAL_ALLOW_UNDEFINED_SYMBOLS := true
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := plugin
LOCAL_SRC_FILES := plugin.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_SHARED_LIBRARIES := dynamic_libraries
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := plugin_user
LOCAL_SRC_FILES := plugin_user.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_SHARED_LIBRARIES := dynamic_libraries plugin
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := plugin_staying
LOCAL_SRC_FILES := plugin.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_SHARED_LIBRARIES := dynamic_libraries
LOCAL_LDFLAGS := -Wl,-z,nodelete
include $(BUILD_SHARED_LIBRARY)
