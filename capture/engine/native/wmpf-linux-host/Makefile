CXX ?= g++
CXXFLAGS ?= -O2 -rdynamic

.PHONY: all clean

all: wmpf-linux-host

wmpf-linux-host: wmpf_linux_host.cpp
	$(CXX) $(CXXFLAGS) $< -ldl -o $@

clean:
	rm -f wmpf-linux-host
