LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := relr
LOCAL_SRC_FILES := relative_relocations.c
LOCAL_LDFLAGS := -Wl,--pack-dyn-relocs=relr
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := android_relr
LOCAL_SRC_FILES := relative_relocations.c
LOCAL_LDFLAGS := -Wl,--pack-dyn-relocs=android+relr,--use-android-relr-tags
include $(BUILD_SHARED_LIBRARY)
