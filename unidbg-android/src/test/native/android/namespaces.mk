LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := dl_android
LOCAL_SRC_FILES := dl_android.c
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := namespaces
LOCAL_SRC_FILES := namespaces.c
LOCAL_SHARED_LIBRARIES := dl_android
LOCAL_LDLIBS := -ldl
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := part
LOCAL_SRC_FILES := part.c
LOCAL_CFLAGS := -DPART=1
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := part_two
LOCAL_SRC_FILES := part.c
LOCAL_CFLAGS := -DPART=2
LOCAL_LDFLAGS := -Wl,-soname,libpart.so
include $(BUILD_SHARED_LIBRARY)
include $(CLEAR_VARS)
LOCAL_MODULE := part_user
LOCAL_SRC_FILES := part_user.c
# The linker takes the caller from the return address, which a jump at the end of a function would leave to the one before
LOCAL_CFLAGS := -fno-optimize-sibling-calls
LOCAL_SHARED_LIBRARIES := part
LOCAL_LDLIBS := -ldl
include $(BUILD_SHARED_LIBRARY)
