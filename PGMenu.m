#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <dlfcn.h>

static UIWindow *gWin;
static UILabel *gStatus;
static int gTries, gTokCalls, gStCalls, gInitCalls, gStrCalls;
static int gPatched;
static int gHits, gLastLen, gSwaps, gResps;
static char gTokBuf[8192];
static NSString *gLastHex;

typedef void *(*str_new_t)(const char *);
static str_new_t pStrNew;
static NSData *gSwapBody;

static void refresh(void);
static void logLine(NSString *s);
static void logResp(NSData *d, NSURLResponse *resp);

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
    id _target;
    NSMutableData *_buf;
}
+ (instancetype)wrap:(id)t;
@end

@implementation PGDlg
+ (instancetype)wrap:(id)t {
    PGDlg *w = [PGDlg alloc];
    w->_target = t;
    w->_buf = [NSMutableData data];
    return w;
}
- (BOOL)respondsToSelector:(SEL)sel {
    return [_target respondsToSelector:sel];
}
- (id)methodSignatureForSelector:(SEL)sel {
    return [_target methodSignatureForSelector:sel];
}
- (void)forwardInvocation:(NSInvocation *)inv {
    [inv invokeWithTarget:_target];
}
- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t didReceiveData:(NSData *)d {
    [_buf appendData:d];
    if ([_target respondsToSelector:_cmd])
        [_target URLSession:s dataTask:t didReceiveData:d];
}
- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t
        didReceiveResponse:(NSURLResponse *)r
        completionHandler:(void (^)(NSURLSessionResponseDisposition))ch {
    if ([_target respondsToSelector:_cmd])
        [_target URLSession:s dataTask:t didReceiveResponse:r completionHandler:ch];
    else
        ch(NSURLSessionResponseAllow);
}
- (void)URLSession:(NSURLSession *)s task:(NSURLSessionTask *)t didCompleteWithError:(NSError *)e {
    logResp(_buf, t.response);
    if ([_target respondsToSelector:_cmd])
        [_target URLSession:s task:t didCompleteWithError:e];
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
    int h = gHits, l = gLastLen, sw = gSwaps, rs = gResps;
    BOOL haveHex = (gLastHex.length > 0);
    BOOL haveSwap = (gSwapBody.length > 0);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gStatus) return;
        gStatus.text = [NSString stringWithFormat:@"p%d tok %d st %d init %d str %d | hit %d len %d swap %d resp %d\nhex %d swapbody %d",
                        p, t, st, in, sr, h, l, sw, rs, haveHex, haveSwap];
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

#pragma mark - network hook

static void note(NSURLRequest *req, NSData *body) {
    if (!req) return;
    if (![req.URL.path containsString:@"auth_v2"]) return;
    NSData *b = body ?: req.HTTPBody;
    gHits++;
    gLastLen = (int)b.length;
    NSMutableString *hex = [NSMutableString string];
    const uint8_t *p = b.bytes;
    for (NSUInteger i = 0; i < b.length; i++) [hex appendFormat:@"%02x", p[i]];
    if (hex.length) gLastHex = [hex copy];
    NSString *head = [hex substringToIndex:MIN((NSUInteger)32, hex.length)];
    NSString *line = [NSString stringWithFormat:@"hit %d %@ len=%lu nil=%d head=%@ hdrs=%@",
                      gHits, req.URL.absoluteString, (unsigned long)b.length,
                      b == nil, head, req.allHTTPHeaderFields];
    logLine(line);
    refresh();
}

static void logResp(NSData *d, NSURLResponse *resp) {
    NSInteger code = [(NSHTTPURLResponse *)resp statusCode];
    NSMutableString *hx = [NSMutableString string];
    const uint8_t *p = d.bytes;
    NSUInteger n = MIN((NSUInteger)80, d.length);
    for (NSUInteger i = 0; i < n; i++) [hx appendFormat:@"%02x", p[i]];
    gResps++;
    logLine([NSString stringWithFormat:@"resp %ld len=%lu head=%@",
             (long)code, (unsigned long)d.length, hx]);
    refresh();
}

static NSURLRequest *maybeSwap(NSURLRequest *req) {
    if (!gSwapBody || !req) return req;
    if (![req.URL.path containsString:@"auth_v2"]) return req;
    NSMutableURLRequest *m = [req mutableCopy];
    m.HTTPBody = gSwapBody;
    [m setValue:[NSString stringWithFormat:@"%lu", (unsigned long)gSwapBody.length]
forHTTPHeaderField:@"Content-Length"];
    gSwaps++;
    return m;
}

static IMP o_ch, o_del, o_plain, o_up, o_upd;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    note(req, nil);
    NSURLRequest *r = maybeSwap(req);
    if (ch && [req.URL.path containsString:@"auth_v2"]) {
        void (^wrapped)(NSData *, NSURLResponse *, NSError *) =
            ^(NSData *d, NSURLResponse *resp, NSError *e) {
                logResp(d, resp);
                ch(d, resp, e);
            };
        return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, r, wrapped);
    }
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, r, ch);
}

static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    note(req, nil);
    NSURLRequest *r = maybeSwap(req);
    id d = del;
    if (del && [req.URL.path containsString:@"auth_v2"])
        d = [PGDlg wrap:del];
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, r, d);
}

static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    note(req, nil);
    NSURLRequest *r = maybeSwap(req);
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, r);
}

static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    note(req, data);
    NSURLRequest *r = maybeSwap(req);
    NSData *d = (gSwapBody && [req.URL.path containsString:@"auth_v2"]) ? gSwapBody : data;
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, r, d);
}

static id h_upd(id self, SEL _cmd, NSURLRequest *req, NSData *data, id del) {
    note(req, data);
    NSURLRequest *r = maybeSwap(req);
    NSData *d = (gSwapBody && [req.URL.path containsString:@"auth_v2"]) ? gSwapBody : data;
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, id))o_upd)(self, _cmd, r, d, del);
}

static void swizzle(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getInstanceMethod(c, sel);
    if (!m) { logLine([NSString stringWithFormat:@"missing %@", NSStringFromSelector(sel)]); return; }
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}

static void installNetHooks(void) {
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:completionHandler:), (IMP)h_ch, &o_ch);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:delegate:), (IMP)h_del, &o_del);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:), (IMP)h_plain, &o_plain);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:), (IMP)h_up, &o_up);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:delegate:), (IMP)h_upd, &o_upd);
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
    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 150, gWin.bounds.size.width - 20, 80)];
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
