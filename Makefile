# IDMPatch - MinGW-w64 build
#
#   make          release build
#   make debug    -Og -g, no strip
#   make clean    remove objects and binary
#
# Override the toolchain on the command line if it lives elsewhere:
#   make CXX=D:/mingw64/bin/g++.exe WINDRES=D:/mingw64/bin/windres.exe

CXX      ?= C:/gcc/bin/g++.exe
WINDRES  ?= C:/gcc/bin/windres.exe

STD      := -std=c++17
WARN     := -Wall -Wextra
# wmain entry point; static runtime so the exe has no MinGW DLL dependency
PLATFORM := -municode -static -static-libgcc -static-libstdc++
LIBS     := -ladvapi32

TARGET   := IDMPatch.exe
OBJS     := IDMPatch.o IDMPatch.res.o

ifeq ($(MODE),debug)
  OPT := -Og -g
else
  OPT := -O2 -s
endif

CXXFLAGS := $(STD) $(WARN) $(PLATFORM) $(OPT)
DEPS     := IDMPatch.h IDMPatch.manifest

.PHONY: all debug clean

all: $(TARGET)

debug:
	$(MAKE) MODE=debug $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) $(OBJS) $(LIBS) -o $@

IDMPatch.o: IDMPatch.cpp $(DEPS)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# windres preprocesses the .rc, which pulls in IDMPatch.manifest
IDMPatch.res.o: IDMPatch.rc IDMPatch.manifest
	$(WINDRES) -I. $< -O coff -o $@

clean:
	rm -f $(OBJS) $(TARGET)
