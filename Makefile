CXX ?= g++
PKG_CONFIG ?= pkg-config

OPT ?= -O1 -pipe
CXXFLAGS ?= -std=c++20 $(OPT) -Wall -Wextra -Wpedantic -pthread -MMD -MP
INCLUDES := -Iinclude $(shell $(PKG_CONFIG) --cflags sqlite3 libcurl openssl ncursesw)
LIBS := $(shell $(PKG_CONFIG) --libs sqlite3 libcurl openssl ncursesw) -pthread

SRCS := \
	src/config.cpp \
	src/security.cpp \
	src/storage.cpp \
	src/net.cpp \
	src/parser.cpp \
	src/scope.cpp \
	src/hidden_discovery.cpp \
	src/crawler.cpp \
	src/tui.cpp

OBJS := $(SRCS:src/%.cpp=build/%.o)
MAIN_OBJ := build/main.o
TEST_OBJ := build/test_all.o

TARGET := soulfinder
TEST_BIN := build/soulfinder_tests

.PHONY: all clean test

all: $(TARGET)

build:
	mkdir -p build

build/%.o: src/%.cpp | build
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

build/test_all.o: tests/test_all.cpp | build
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

$(TARGET): $(OBJS) $(MAIN_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LIBS)

$(TEST_BIN): $(OBJS) $(TEST_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf build $(TARGET)

-include $(OBJS:.o=.d) $(MAIN_OBJ:.o=.d) $(TEST_OBJ:.o=.d)
