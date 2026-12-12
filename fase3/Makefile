CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
TARGET = desenmascarar_atacante

all: $(TARGET)

$(TARGET): main.cpp
	$(CXX) $(CXXFLAGS) -o $(TARGET) main.cpp

clean:
	rm -f $(TARGET) $(TARGET).exe