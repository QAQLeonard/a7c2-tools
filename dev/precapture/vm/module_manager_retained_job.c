#include <stdint.h>
static volatile uint32_t resident;
__attribute__((constructor))static void start(void){resident=0x50434150u;}
__attribute__((visibility("default"))) uint32_t camera_retained_probe(void){return resident;}
