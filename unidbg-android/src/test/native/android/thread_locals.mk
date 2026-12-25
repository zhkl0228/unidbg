LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := thread_locals_needed
LOCAL_SRC_FILES := thread_locals_needed.c
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := thread_locals
LOCAL_SRC_FILES := thread_locals.c
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_SHARED_LIBRARIES := thread_locals_needed
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := thread_locals_program
LOCAL_SRC_FILES := thread_locals_program.c
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_LDFLAGS := -rdynamic
LOCAL_SHARED_LIBRARIES := thread_locals_needed thread_locals_fixed
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := thread_locals_missing
LOCAL_SRC_FILES := thread_locals_missing.c
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_ALLOW_UNDEFINED_SYMBOLS := true
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := thread_locals_fixed
LOCAL_SRC_FILES := thread_locals_fixed.c
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_MODULE_PATH += $(LOCAL_PATH)
include $(BUILD_SHARED_LIBRARY)
