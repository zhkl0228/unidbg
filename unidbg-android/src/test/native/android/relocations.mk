LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := relocations
LOCAL_SRC_FILES := relocations.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_ALLOW_UNDEFINED_SYMBOLS := true
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := interposition
LOCAL_SRC_FILES := interposition.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := interposition_program
LOCAL_SRC_FILES := interposition.c
LOCAL_CFLAGS := -DPROGRAM
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDFLAGS := -Wl,--export-dynamic
LOCAL_SHARED_LIBRARIES := interposition
include $(BUILD_EXECUTABLE)

# What version_user is linked to, in place of which it finds the older one of installed_app.mk
include $(CLEAR_VARS)
LOCAL_MODULE := symbol_versions_newer
LOCAL_SRC_FILES := symbol_versions.c
LOCAL_CFLAGS := -DNEWER
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_LDFLAGS := -Wl,--version-script=$(LOCAL_PATH)/symbol_versions_newer.map -Wl,-soname,libsymbol_versions.so
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := version_user
LOCAL_SRC_FILES := version_user.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_SHARED_LIBRARIES := symbol_versions_newer
include $(BUILD_SHARED_LIBRARY)
