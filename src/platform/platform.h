#ifndef PLATFORM_H
#define PLATFORM_H

#if defined(_WIN32)
  #define PLATFORM_WINDOWS 1
#elif defined(__APPLE__) || defined(__linux__)
  #define PLATFORM_UNIX 1
#else
  #error Unsupported platform
#endif

#endif // PLATFORM_H
