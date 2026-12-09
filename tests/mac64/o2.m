/* tests/mac64 o2: an Objective-C exception thrown by Foundation and caught by the program. Not carried by batch 1 (the
   program's frames have no unwind information the Mac's unwinder can read): run.sh reports it as a known gap until
   the exception batch, and as a pass from then on. */
#import <Foundation/Foundation.h>
int main(void) {
    @autoreleasepool {
        @try { [NSException raise:@"M64Test" format:@"code %d", 5]; }
        @catch (NSException *e) { printf("caught %s %s\n", e.name.UTF8String, e.reason.UTF8String); }
        @try { NSArray *a = @[@1]; (void)a[3]; } @catch (NSException *e) { printf("caught %s\n", e.name.UTF8String); }
    }
    return 0;
}
