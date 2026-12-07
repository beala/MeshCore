// littlefs 1.7 in the nRF52 core allocates with FreeRTOS calls; on the PC they are malloc/free.
#include <stdlib.h>
void* pvPortMalloc(size_t n) { return malloc(n); }
void vPortFree(void* p) { free(p); }
