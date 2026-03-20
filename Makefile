CXX      := clang++
CXXFLAGS := -std=c++20 -Wall -Wextra -I.
LDFLAGS  := -lbpf -lxdp -lelf -lz

MODE     ?= debug
BUILD    := build

ifeq ($(MODE),release)
    CXXFLAGS += -O2 -DNDEBUG
else ifeq ($(MODE),reldbg)
    CXXFLAGS += -O2 -g
else
    CXXFLAGS += -O0 -g3
endif

SRC      := main.cpp HtLib/Linux/linux_impl.cpp
OBJ      := $(patsubst %.cpp,$(BUILD)/%.o,$(SRC))
BPF_OBJ  := $(BUILD)/af_xdp_kern.o
TARGET   := $(BUILD)/broring

$(TARGET): $(OBJ) | $(BPF_OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

$(BUILD)/%.o: %.cpp | $(BUILD)/HtLib/Linux
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BPF_OBJ): af_xdp_kern.c | $(BUILD)
	clang -O2 -target bpf -c $< -o $@

$(BUILD) $(BUILD)/HtLib/Linux:
	mkdir -p $@

clean:
	rm -rf $(BUILD)

.PHONY: clean
