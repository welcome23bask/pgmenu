#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <dlfcn.h>

static UIWindow *gWin;
static UILabel *gStatus;
static int gTries, gTokCalls, gStCalls, gInitCalls, gStrCalls;
static int gPatched;
static int gHits, gLastLen, gSwaps, gPatchedOk, gResps;
static char gTokBuf[8192];
static NSString *gLastHex;
static char gPath = '-';
static char gDiag[128];

typedef void *(*str_new_t)(const char *);
static str_new_t pStrNew;
static NSData *gSwapBody;
static int gLoggedBody;

static void refresh(void);
static void logLine(NSString *s);
static void logResp(NSData *d, NSURLResponse *r);

@interface PGTap : NSObject
@end
@implementation PGTap
- (void)tap:(id)s {
    if (gLastHex.length) {
        UIPasteboard.generalPasteboard.string = gLastHex;
        dispatch_async(dispatch_get_main_queue(), ^{
            gStatus.text = @"COPIED - paste it";
        });
    }
}
@end
static PGTap *gTap;

@interface PGDlg : NSProxy
{
    id _t;
    NSMutableDictionary *_bufs;
}
+ (instancetype)wrap:(id)t;
@end
@implementation PGDlg
+ (instancetype)wrap:(id)t {
    PGDlg *w = [PGDlg alloc];
    w->_t = t;
    w->_bufs = [NSMutableDictionary dictionary];
    return w;
}
- (BOOL)respondsToSelector:(SEL)s { return [_t respondsToSelector:s]; }
- (id)methodSignatureForSelector:(SEL)s { return [_t methodSignatureForSelector:s]; }
- (void)forwardInvocation:(NSInvocation *)inv { [inv invokeWithTarget:_t]; }

- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t didReceiveData:(NSData *)d {
    if ([t.originalRequest.URL.path containsString:@"auth_v2"]) {
        NSValue *k = [NSValue valueWithPointer:(__bridge void *)t];
        NSMutableData *b = _bufs[k];
        if (!b) { b = [NSMutableData data]; _bufs[k] = b; }
        [b appendData:d];
    }
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s dataTask:t didReceiveData:d];
}

- (void)URLSession:(NSURLSession *)s task:(NSURLSessionTask *)t didCompleteWithError:(NSError *)e {
    if ([t.originalRequest.URL.path containsString:@"auth_v2"]) {
        NSValue *k = [NSValue valueWithPointer:(__bridge void *)t];
        NSData *b = _bufs[k];
        logResp(b, t.response);
    }
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s task:t didCompleteWithError:e];
}
@end

static void loadTok(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"token.txt"];
    NSString *t = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    if (!t.length)
        t = [NSString stringWithContentsOfFile:[[NSBundle mainBundle] pathForResource:@"token" ofType:@"txt"]
                                     encoding:NSUTF8StringEncoding error:nil];
    t = [t stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    gTokBuf[0] = 0;
    if (t.length < sizeof(gTokBuf))
        strcpy(gTokBuf, t.UTF8String);
}

static void logLine(NSString *s) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"hook.log"];
    NSString *old = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if (old.length > 6000)
        old = [old substringFromIndex:old.length - 6000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES
                                                encoding:NSUTF8StringEncoding error:nil];
}

static void logResp(NSData *d, NSURLResponse *r) {
    NSInteger code = [(NSHTTPURLResponse *)r statusCode];
    NSMutableString *hx = [NSMutableString string];
    const uint8_t *p = d.bytes;
    NSUInteger n = MIN((NSUInteger)120, d.length);
    for (NSUInteger i = 0; i < n; i++) [hx appendFormat:@"%02x", p[i]];
    gResps++;
    logLine([NSString stringWithFormat:@"resp %ld len=%lu head=%@",
             (long)code, (unsigned long)d.length, hx]);
    refresh();
}

static NSData *parseHex(NSString *h) {
    if (!h.length) return nil;
    NSMutableString *clean = [NSMutableString string];
    for (NSUInteger i = 0; i < h.length; i++) {
        unichar c = [h characterAtIndex:i];
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
            [clean appendFormat:@"%c", c];
    }
    if (clean.length < 2 || (clean.length % 2)) return nil;
    NSMutableData *d = [NSMutableData dataWithCapacity:clean.length / 2];
    for (NSUInteger i = 0; i < clean.length; i += 2) {
        unsigned v = 0;
        NSScanner *sc = [NSScanner scannerWithString:[clean substringWithRange:NSMakeRange(i, 2)]];
        [sc scanHexInt:&v];
        uint8_t b = (uint8_t)v;
        [d appendBytes:&b length:1];
    }
    return [d copy];
}

static void fetchSwap(void) {
    NSURL *u = [NSURL URLWithString:@"https://raw.githubusercontent.com/welcome23bask/pgmenu/main/pgbody.hex"];
    [[[NSURLSession sharedSession] dataTaskWithURL:u
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            if (!d.length) return;
            NSString *h = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
            NSData *parsed = parseHex(h);
            if (parsed.length) {
                gSwapBody = parsed;
                logLine([NSString stringWithFormat:@"swap body fetched len=%lu",
                         (unsigned long)parsed.length]);
                refresh();
            }
        }] resume];
}

static uintptr_t findUnity(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return _dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static void patchSlot(uintptr_t base, uintptr_t rva, void *fn) {
    uintptr_t *slot = (uintptr_t *)(base + rva);
    vm_protect(mach_task_self(), (vm_address_t)slot, sizeof(void *), false,
               VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    *slot = (uintptr_t)fn | 0x1000000000000ULL;
}

static void *tokStub(void *m) {
    gTokCalls++;
    return pStrNew(gTokBuf);
}

static long statusStub(void *m) {
    gStCalls++;
    return 1;
}

static void initStub(int v, void *m) {
    gInitCalls++;
}

static void *strStub(void *m) {
    gStrCalls++;
    return NULL;
}

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static void refresh(void) {
    int p = gPatched, t = gTokCalls, st = gStCalls, in = gInitCalls, sr = gStrCalls;
    int h = gHits, l = gLastLen, sw = gSwaps, po = gPatchedOk, rs = gResps;
    BOOL haveHex = (gLastHex.length > 0);
    BOOL haveSwap = (gSwapBody.length > 0);
    char path = gPath;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gStatus) return;
        NSString *a = [NSString stringWithFormat:@"v16 %c | p%d tok %d st %d init %d str %d",
                       path, p, t, st, in, sr];
        NSString *b = [NSString stringWithFormat:@"hit %d len %d swap %d patched %d resp %d",
                       h, l, sw, po, rs];
        NSString *c = [NSString stringWithFormat:@"hex %d swapbody %d", haveHex, haveSwap];
        gStatus.text = [NSString stringWithFormat:@"%@\n%@\n%@", a, b, c];
    });
}

static void tryPatch(void) {
    if (gPatched) return;
    if (!pStrNew) pStrNew = (str_new_t)dlsym(RTLD_DEFAULT, "il2cpp_string_new");
    uintptr_t base = findUnity();
    if (!base || !pStrNew) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{ tryPatch(); });
        return;
    }
    patchSlot(base, 0xbbec688, (void *)tokStub);
    patchSlot(base, 0xbbec690, (void *)statusStub);
    patchSlot(base, 0xbbec6a8, (void *)initStub);
    patchSlot(base, 0xbbec6a0, (void *)strStub);
    gPatched = 1;
    refresh();
}

#pragma mark - body patch

static NSArray *knownKeys(void) {
    static NSArray *a;
    if (!a) {
        a = @[@"device_model", @"cpu_model", @"cpu_cores", @"ram", @"uniq_id",
              @"apk_sig", @"version", @"cpu_frequency", @"platform",
              @"device_id", @"app_check_status", @"hash", @"id_seed"];
    }
    return a;
}

static NSData *parseAndPatch(NSData *in, uint8_t k8, uint8_t hi, NSUInteger *outPos) {
    const uint8_t *b = in.bytes;
    NSUInteger n = in.length;
    NSArray *known = knownKeys();
    NSMutableArray *keys = [NSMutableArray array];
    NSMutableArray *vals = [NSMutableArray array];
    NSUInteger pos = 0;

    while (pos + 4 <= n) {
        uint16_t kl = (uint16_t)(b[pos] | (b[pos + 1] << 8));
        uint16_t vl = (uint16_t)(b[pos + 2] | (b[pos + 3] << 8));
        pos += 4;
        if ((kl & 1) || (vl & 1)) {
            *outPos = pos;
            snprintf(gDiag, sizeof(gDiag), "odd len at %lu k=%02x", (unsigned long)pos, k8);
            return nil;
        }
        NSUInteger kc = kl / 2, vc = vl / 2;
        if (kc == 0 || pos + (kc + vc) * 2 > n) {
            *outPos = pos;
            snprintf(gDiag, sizeof(gDiag), "bounds at %lu k=%02x", (unsigned long)pos, k8);
            return nil;
        }

        NSMutableString *key = [NSMutableString string];
        for (NSUInteger i = 0; i < kc; i++)
            [key appendFormat:@"%c", (uint8_t)(b[pos + i * 2] + k8)];
        pos += kc * 2;

        NSMutableString *val = [NSMutableString string];
        for (NSUInteger i = 0; i < vc; i++)
            [val appendFormat:@"%c", (uint8_t)(b[pos + i * 2] + k8)];
        pos += vc * 2;

        while (val.length && [val characterAtIndex:val.length - 1] == 0)
            [val deleteCharactersInRange:NSMakeRange(val.length - 1, 1)];

        if (![known containsObject:key]) {
            *outPos = pos;
            snprintf(gDiag, sizeof(gDiag), "badkey %s at %lu k=%02x",
                     key.UTF8String, (unsigned long)pos, k8);
            return nil;
        }
        [keys addObject:key];
        [vals addObject:val];
    }
    if (keys.count == 0) {
        *outPos = pos;
        snprintf(gDiag, sizeof(gDiag), "nokeys k=%02x", k8);
        return nil;
    }

    for (NSUInteger i = 0; i < keys.count; i++) {
        if ([keys[i] isEqualToString:@"app_check_status"])
            vals[i] = @"unavailable";
    }

    NSMutableData *out = [NSMutableData data];
    for (NSUInteger i = 0; i < keys.count; i++) {
        NSString *key = keys[i];
        NSString *val = vals[i];
        uint16_t kl = (uint16_t)(key.length * 2);
        uint16_t vl = (uint16_t)(val.length * 2);
        uint8_t hdr[4] = { (uint8_t)(kl & 0xFF), (uint8_t)(kl >> 8),
                           (uint8_t)(vl & 0xFF), (uint8_t)(vl >> 8) };
        [out appendBytes:hdr length:4];
        NSString *s = [key stringByAppendingString:val];
        for (NSUInteger j = 0; j < s.length; j++) {
            uint8_t low = (uint8_t)([s characterAtIndex:j] - k8);
            uint8_t pair[2] = { low, hi };
            [out appendBytes:pair length:2];
        }
    }
    if (pos < n)
        [out appendBytes:(b + pos) length:(n - pos)];
    return out;
}

static NSData *buildPatchedBody(NSData *in) {
    if (in.length < 8) return nil;
    const uint8_t *b = in.bytes;
    uint8_t hi = b[5];
    NSUInteger bestPos = 0;
    char bestDiag[128] = "none";
    for (int k = 0; k < 256; k++) {
        NSUInteger p = 0;
        NSData *out = parseAndPatch(in, (uint8_t)k, hi, &p);
        if (out) return out;
        if (p > bestPos) {
            bestPos = p;
            snprintf(bestDiag, sizeof(bestDiag), "%s", gDiag);
        }
    }
    snprintf(gDiag, sizeof(gDiag), "%s", bestDiag);
    return nil;
}

#pragma mark - network hook

static void note(NSURLRequest *req, NSData *body, char path) {
    if (!req) return;
    if (![req.URL.path containsString:@"auth_v2"]) return;
    gPath = path;
    NSData *b = body ?: req.HTTPBody;
    gHits++;
    gLastLen = (int)b.length;
    NSMutableString *hex = [NSMutableString string];
    const uint8_t *p = b.bytes;
    for (NSUInteger i = 0; i < b.length; i++) [hex appendFormat:@"%02x", p[i]];
    if (hex.length) gLastHex = [hex copy];
    NSString *head = [hex substringToIndex:MIN((NSUInteger)32, hex.length)];
    logLine([NSString stringWithFormat:@"hit %d path=%c len=%lu nil=%d head=%@",
             gHits, path, (unsigned long)b.length, b == nil, head]);
    refresh();
}

static NSURLRequest *maybeSwap(NSURLRequest *req, NSData *body) {
    if (!req) return req;
    if (![req.URL.path containsString:@"auth_v2"]) return req;
    NSData *orig = body ?: req.HTTPBody;
    NSData *out = orig.length ? buildPatchedBody(orig) : nil;
    if (out) gPatchedOk++;
    else {
        out = gSwapBody;
        logLine([NSString stringWithFormat:@"patchfail: %s", gDiag]);
    }
    if (!out) return req;
    NSMutableURLRequest *m = [req mutableCopy];
    m.HTTPBody = out;
    NSString *cl = [NSString stringWithFormat:@"%lu", (unsigned long)out.length];
    [m setValue:cl forHTTPHeaderField:@"Content-Length"];
    gSwaps++;
    if (gLoggedBody < 3) {
        gLoggedBody++;
        NSMutableString *hx = [NSMutableString string];
        const uint8_t *p = out.bytes;
        for (NSUInteger i = 0; i < out.length; i++) [hx appendFormat:@"%02x", p[i]];
        logLine([NSString stringWithFormat:@"swapped %d len=%lu hex=%@",
                 gLoggedBody, (unsigned long)out.length, hx]);
    }
    return m;
}

static IMP o_ch, o_del, o_plain, o_up, o_upd, o_sess;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    note(req, nil, 'c');
    NSURLRequest *r = maybeSwap(req, nil);
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, r, ch);
}

static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    note(req, nil, 'd');
    NSURLRequest *r = maybeSwap(req, nil);
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, r, del);
}

static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    note(req, nil, 'p');
    NSURLRequest *r = maybeSwap(req, nil);
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, r);
}

static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    note(req, data, 'u');
    NSURLRequest *r = maybeSwap(req, data);
    NSData *d = (r != req) ? r.HTTPBody : data;
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, r, d);
}

static id h_upd(id self, SEL _cmd, NSURLRequest *req, NSData *data, id del) {
    note(req, data, 'U');
    NSURLRequest *r = maybeSwap(req, data);
    NSData *d = (r != req) ? r.HTTPBody : data;
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, id))o_upd)(self, _cmd, r, d, del);
}

static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    id d = del ? [PGDlg wrap:del] : del;
    return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, d, q);
}

static void swizzle(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getInstanceMethod(c, sel);
    if (!m) { logLine([NSString stringWithFormat:@"missing %@", NSStringFromSelector(sel)]); return; }
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}

static void swizzleClass(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getClassMethod(c, sel);
    if (!m) { logLine([NSString stringWithFormat:@"missing cls %@", NSStringFromSelector(sel)]); return; }
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}

static void installNetHooks(void) {
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:completionHandler:), (IMP)h_ch, &o_ch);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:delegate:), (IMP)h_del, &o_del);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:), (IMP)h_plain, &o_plain);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:), (IMP)h_up, &o_up);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:delegate:), (IMP)h_upd, &o_upd);
    swizzleClass(NSURLSession.class, @selector(sessionWithConfiguration:delegate:delegateQueue:), (IMP)h_sess, &o_sess);
    logLine(@"net hooks installed");
}

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (!sc) {
        if (gTries++ < 60)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ build(); });
        return;
    }
    gWin = [[UIWindow alloc] initWithWindowScene:sc];
    gWin.windowLevel = UIWindowLevelAlert + 100;
    gWin.backgroundColor = UIColor.clearColor;
    gWin.rootViewController = [UIViewController new];
    [gWin makeKeyAndVisible];
    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 150, gWin.bounds.size.width - 20, 90)];
    gStatus.numberOfLines = 0;
    gStatus.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gStatus.textColor = UIColor.greenColor;
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = @"...";
    gStatus.userInteractionEnabled = YES;
    gTap = [PGTap new];
    [gStatus addGestureRecognizer:[[UITapGestureRecognizer alloc] initWithTarget:gTap action:@selector(tap:)]];
    [gWin.rootViewController.view addSubview:gStatus];
    refresh();
    [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *t) { refresh(); }];
}

__attribute__((constructor)) static void start(void) {
    loadTok();
    fetchSwap();
    installNetHooks();
    tryPatch();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
