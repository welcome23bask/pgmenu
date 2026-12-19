#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>
#import <string.h>

static NSString *gToken;
static UIWindow *gWin;
static UILabel *gStatus;
static int gTries;

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static void note(NSString *s) {
    dispatch_async(dispatch_get_main_queue(), ^{ if (gStatus) gStatus.text = s; });
}

static BOOL makeRWX(uintptr_t a) {
    vm_size_t ps = vm_page_size;
    uintptr_t page = a & ~(uintptr_t)(ps - 1);
    if (mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) return YES;
    if (vm_protect(mach_task_self(), page, ps, FALSE,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) == KERN_SUCCESS) return YES;
    return NO;
}

static uintptr_t findCave(uintptr_t *outEnd) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (!n || !strstr(n, "UnityFramework")) continue;

        const struct mach_header_64 *h =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!h) return 0;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);

        uintptr_t textEnd = 0, lastSec = 0;
        const uint8_t *p = (const uint8_t *)(h + 1);
        for (uint32_t c = 0; c < h->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *s = (const struct segment_command_64 *)lc;
                if (!strcmp(s->segname, "__TEXT")) {
                    textEnd = (uintptr_t)(s->vmaddr + s->vmsize + slide);
                    const struct section_64 *sec =
                        (const struct section_64 *)((const uint8_t *)s + sizeof(*s));
                    for (uint32_t k = 0; k < s->nsects; k++) {
                        uintptr_t e = (uintptr_t)(sec[k].addr + sec[k].size + slide);
                        if (e > lastSec) lastSec = e;
                    }
                }
            }
            p += lc->cmdsize;
        }
        if (!textEnd || textEnd <= lastSec + 16) continue;
        if (outEnd) *outEnd = textEnd;

        for (uintptr_t a = (textEnd - 16) & ~(uintptr_t)3; a >= lastSec; a -= 4) {
            uint32_t *q = (uint32_t *)a;
            if (q[0] == 0 && q[1] == 0 && q[2] == 0 && q[3] == 0) return a;
            if (a < lastSec + 4) break;
        }
    }
    return 0;
}

static void run(void) {
    NSString *p = [[NSBundle mainBundle] pathForResource:@"token" ofType:@"txt"];
    gToken = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    gToken = [gToken stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!gToken.length) { note(@"no token file"); return; }

    uintptr_t b = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            b = _dyld_get_image_vmaddr_slide(i);
    }
    if (!b) { note(@"no UnityFramework"); return; }

    uintptr_t end = 0;
    uintptr_t cave = findCave(&end);
    if (!cave) { note([NSString stringWithFormat:@"no cave, textEnd %lx", (unsigned long)end]); return; }

    if (!makeRWX(cave)) { note([NSString stringWithFormat:@"cave rwx fail %lx", (unsigned long)cave]); return; }

    uint32_t *c = (uint32_t *)cave;
    c[0] = 0x58000040;
    c[1] = 0xD65F03C0;
    *(uintptr_t *)(cave + 8) = (uintptr_t)(__bridge void *)gToken;
    sys_icache_invalidate((void *)cave, 16);

    uintptr_t target = b + 0x47EDC08;
    if (!makeRWX(target)) { note(@"target rwx fail"); return; }

    int64_t imm = ((int64_t)cave - (int64_t)target) / 4;
    if (imm < -(1 << 25) || imm >= (1 << 25)) {
        note([NSString stringWithFormat:@"range %lx", (unsigned long)cave]);
        return;
    }
    *(uint32_t *)target = 0x14000000 | (uint32_t)(imm & 0x03FFFFFF);
    sys_icache_invalidate((void *)target, 4);
    note([NSString stringWithFormat:@"hook ok cave %lx", (unsigned long)cave]);
}

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (!sc) {
        if (gTries++ < 40)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ build(); });
        return;
    }
    gWin = [[UIWindow alloc] initWithWindowScene:sc];
    gWin.windowLevel = UIWindowLevelAlert + 100;
    gWin.backgroundColor = UIColor.clearColor;
    gWin.rootViewController = [UIViewController new];
    [gWin makeKeyAndVisible];
    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 150, gWin.bounds.size.width - 20, 80)];
    gStatus.numberOfLines = 0;
    gStatus.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gStatus.textColor = UIColor.greenColor;
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = @"...";
    [gWin.rootViewController.view addSubview:gStatus];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ run(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
