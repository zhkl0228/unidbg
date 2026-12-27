LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := static_program
LOCAL_SRC_FILES := static_program.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_CFLAGS := -fno-emulated-tls
LOCAL_LDFLAGS := -static
include $(BUILD_EXECUTABLE)

# That of the NDK does not relocate itself, and crashes
include $(CLEAR_VARS)
LOCAL_MODULE := static_pie_program
LOCAL_SRC_FILES := static_pie_program.c
LOCAL_MODULE_PATH += $(LOCAL_PATH)
LOCAL_ARM_MODE := arm
LOCAL_CFLAGS := -fPIE -fno-stack-protector -ffreestanding
LOCAL_LDFLAGS := -static-pie -nostdlib
include $(BUILD_EXECUTABLE)
