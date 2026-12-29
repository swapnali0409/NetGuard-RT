.RECIPEPREFIX := >
.DEFAULT_GOAL := all

CC = gcc
CFLAGS ?= -Wall -Wextra -O2 -g
CFLAGS += -fstack-protector-strong -fPIE

CPPFLAGS += -Iinclude -D_FORTIFY_SOURCE=2

LDFLAGS += -pie -Wl,-z,relro,-z,now,-z,noexecstack

LDLIBS += -lpcap -pthread

BUILD_DIR = build
TARGET = $(BUILD_DIR)/netguard

SOURCES = $(wildcard src/*.c)
OBJECTS = $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SOURCES))
DEPS = $(OBJECTS:.o=.d)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJECTS)
>$(CC) $(LDFLAGS) $(OBJECTS) -o $@ $(LDLIBS)

$(BUILD_DIR)/%.o: src/%.c
>mkdir -p $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CFLAGS) -pthread -MMD -MP -c $< -o $@

clean:
>rm -rf $(BUILD_DIR)

-include $(DEPS)
