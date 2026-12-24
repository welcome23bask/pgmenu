#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <dlfcn.h>

static UIWindow *gWin;
static UIWindow *gMenuWin;
static UIView *gPanel;
static UIView *gEspView;
static UILabel *gStatus;
static UILabel *gEspLabel;
static int gTries, gTokCalls, gStCalls, gInitCalls, gStrCalls;
static int gPatched;
static int gHits, gLastLen, gResps;
static char gTokBuf[8192];
static NSString *gLastHex;
static char gPath = '-';
static BOOL gEsp = NO;
static BOOL gMenuOpen = NO;
static CGPoint gMenuOrigin;

static CGRect gBoxes[32];
static int gBoxCount;
static int gEspTick;

typedef void *(*str_new_t)(const char *);
static str_new_t pStrNew;

static void refresh(void);
static void logLine(NSString *s);
static void logResp(NSData *d, NSURLResponse *r);

typedef struct { float x, y, z; } V3;

@interface ESPView : UIView
@end
@implementation ESPView
- (void)drawRect:(CGRect)r {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;
    CGContextSetLineWidth(ctx, 2.0);
    CGContextSetStrokeColorWithColor(ctx, [UIColor colorWithRed:1.0 green:0.2 blue:0.2 alpha:1.0].CGColor);
    for (int i = 0; i < gBoxCount; i++)
        CGContextStrokeRect(ctx, gBoxes[i]);
}
@end

@interface PGM : NSObject
@end
@implementation PGM
- (void)toggle:(id)s {
    gMenuOpen = !gMenuOpen;
    BOOL open = gMenuOpen;
    dispatch_async(dispatch_get_main_queue(), ^{
        gPanel.hidden = !open;
        gMenuWin.frame = CGRectMake(gMenuOrigin.x, gMenuOrigin.y, open ? 214 : 44, open ? 146 : 44);
    });
}
- (void)pan:(UIPanGestureRecognizer *)g {
    CGPoint t = [g translationInView:nil];
    gMenuOrigin.x += t.x;
    gMenuOrigin.y += t.y;
    gMenuWin.frame = CGRectMake(gMenuOrigin.x, gMenuOrigin.y,
                                gMenuOpen ? 214 : 44, gMenuOpen ? 146 : 44);
    [g setTranslation:CGPointZero inView:nil];
}
- (void)espChanged:(UISwitch *)sw {
    gEsp = sw.isOn;
    dispatch_async(dispatch_get_main_queue(), ^{
        gEspLabel.textColor = gEsp ? [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0]
                                   : [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    });
    logLine([NSString stringWithFormat:@"esp=%d", gEsp]);
}
@end
static PGM *gMenuTarget;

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
    if (old.length > 8000)
        old = [old substringFromIndex:old.length - 8000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES
                                                encoding:NSUTF8StringEncoding error:nil];
}

static void logResp(NSData *d, NSURLResponse *r) {
    NSInteger code = [(NSHTTPURLResponse *)r statusCode];
    NSMutableString *hx = [NSMutableString string];
    const uint8_t *p = d.bytes;
    NSUInteger n = MIN((NSUInteger)300, d.length);
    for (NSUInteger i = 0; i < n; i++) [hx appendFormat:@"%02x", p[i]];
    gResps++;
    logLine([NSString stringWithFormat:@"resp %ld len=%lu head=%@",
             (long)code, (unsigned long)d.length, hx]);
    refresh();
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

static void *tokStub(void *m) { gTokCalls++; return pStrNew(gTokBuf); }
static long statusStub(void *m) { gStCalls++; return 1; }
static void initStub(int v, void *m) { gInitCalls++; }
static void *strStub(void *m) { gStrCalls++; return NULL; }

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
    int h = gHits, l = gLastLen, rs = gResps;
    char path = gPath;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gStatus) return;
        NSString *a = [NSString stringWithFormat:@"v33 %c | p%d tok %d st %d init %d str %d",
                       path, p, t, st, in, sr];
        NSString *b = [NSString stringWithFormat:@"hit %d len %d resp %d", h, l, rs];
        gStatus.text = [NSString stringWithFormat:@"%@\n%@", a, b];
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

#pragma mark - App Attest

static int gAttestTries;

static void hookAttest(void) {
    static BOOL done = NO;
    if (done) return;
    dlopen("/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck", RTLD_NOW);
    Class c = NSClassFromString(@"DCAppAttestService");
    if (!c) {
        if (gAttestTries++ < 100)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC),
                           dispatch_get_main_queue(), ^{ hookAttest(); });
        else
            logLine(@"DCAppAttestService never appeared");
        return;
    }
    Method m = class_getInstanceMethod(c, @selector(isSupported));
    if (!m) { logLine(@"no isSupported"); return; }
    IMP no = imp_implementationWithBlock(^BOOL(id _self) { return NO; });
    method_setImplementation(m, no);
    done = YES;
    logLine(@"isSupported -> NO");
}

#pragma mark - il2cpp

static void *findClass(const char *ns, const char *name) {
    void *dom_get = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    void *asm_get = dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    void *img_get = dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    void *cls_from = dlsym(RTLD_DEFAULT, "il2cpp_class_from_name");
    if (!dom_get || !asm_get || !img_get || !cls_from) return NULL;
    void *dom = ((void *(*)(void))dom_get)();
    size_t n = 0;
    void **asms = ((void **(*)(void *, size_t *))asm_get)(dom, &n);
    for (size_t i = 0; i < n; i++) {
        void *img = ((void *(*)(void *))img_get)(asms[i]);
        void *c = ((void *(*)(void *, const char *, const char *))cls_from)(img, ns, name);
        if (c) return c;
    }
    return NULL;
}

static void *getList(void) {
    void *cls = findClass("", "丐丑丟丐丘丏丄丏丙");
    if (!cls) return NULL;
    void *fld_from = dlsym(RTLD_DEFAULT, "il2cpp_class_get_field_from_name");
    void *fld_static = dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    if (!fld_from || !fld_static) return NULL;
    void *fld = ((void *(*)(void *, const char *))fld_from)(cls, "下不丏丞下三丗与业");
    if (!fld) return NULL;
    void *val = NULL;
    ((void (*)(void *, void *))fld_static)(fld, &val);
    return val;
}

static void drawESP(void) {
    gEspTick++;
    BOOL verbose = (gEspTick % 10) == 0;
    if (!gEsp) {
        if (gBoxCount) {
            gBoxCount = 0;
            dispatch_async(dispatch_get_main_queue(), ^{ [gEspView setNeedsDisplay]; });
        }
        return;
    }
    void *attach = dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");
    void *dom_get = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    if (attach && dom_get) ((void *(*)(void *))attach)(((void *(*)(void))dom_get)());

    void *list = getList();
    if (verbose) logLine([NSString stringWithFormat:@"e1 list=%p", list]);
    if (!list) return;

    int32_t sz = *(int32_t *)((char *)list + 0x18);
    void **items = *(void ***)((char *)list + 0x10);
    if (verbose) logLine([NSString stringWithFormat:@"e2 sz=%d items=%p", sz, items]);
    if (sz <= 0 || !items) return;

    void *camCls = findClass("UnityEngine", "Camera");
    void *trCls = findClass("UnityEngine", "Transform");
    if (verbose) logLine([NSString stringWithFormat:@"e3 camCls=%p trCls=%p", camCls, trCls]);
    if (!camCls || !trCls) return;

    void *m_from = dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
    void *invoke = dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!m_from || !invoke) return;

    void *getMain = ((void *(*)(void *, const char *, int))m_from)(camCls, "get_main", 0);
    void *w2s = ((void *(*)(void *, const char *, int))m_from)(camCls, "WorldToScreenPoint", 1);
    void *getPos = ((void *(*)(void *, const char *, int))m_from)(trCls, "get_position", 0);
    if (verbose) logLine([NSString stringWithFormat:@"e4 main=%p w2s=%p pos=%p", getMain, w2s, getPos]);
    if (!getMain || !w2s || !getPos) return;

    void *exc = NULL;
    void *cam = ((void *(*)(void *, void *, void **, void **))invoke)(getMain, NULL, NULL, &exc);
    if (verbose) logLine([NSString stringWithFormat:@"e5 cam=%p exc=%p", cam, exc]);
    if (!cam || exc) return;

    CGFloat H = UIScreen.mainScreen.bounds.size.height;
    int n = 0;
    for (int i = 0; i < sz && n < 32; i++) {
        void *p = items[i];
        if (!p) continue;
        void *tr = *(void **)((char *)p + 0x488);
        if (!tr) continue;
        if (verbose) logLine([NSString stringWithFormat:@"e6 p%d tr=%p", i, tr]);
        exc = NULL;
        void *ret = ((void *(*)(void *, void *, void **, void **))invoke)(getPos, tr, NULL, &exc);
        if (!ret || exc) continue;
        V3 pos = *(V3 *)ret;
        void *args[1] = { &pos };
        exc = NULL;
        void *sret = ((void *(*)(void *, void *, void **, void **))invoke)(w2s, cam, args, &exc);
        if (!sret || exc) continue;
        V3 sp = *(V3 *)sret;
        if (sp.z <= 0) continue;
        float h = 1400.0f / sp.z;
        if (h < 8) h = 8;
        if (h > 220) h = 220;
        float w = h * 0.45f;
        gBoxes[n++] = CGRectMake(sp.x - w / 2, H - sp.y - h / 2, w, h);
    }
    gBoxCount = n;
    if (verbose) logLine([NSString stringWithFormat:@"e7 n=%d", n]);
    dispatch_async(dispatch_get_main_queue(), ^{ [gEspView setNeedsDisplay]; });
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
    logLine([NSString stringWithFormat:@"hit %d path=%c len=%lu",
             gHits, path, (unsigned long)b.length]);
    refresh();
}

static IMP o_ch, o_del, o_plain, o_up, o_upd, o_sess;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    note(req, nil, 'c');
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, req, ch);
}
static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    note(req, nil, 'd');
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, req, del);
}
static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    note(req, nil, 'p');
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, req);
}
static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    note(req, data, 'u');
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, req, data);
}
static id h_upd(id self, SEL _cmd, NSURLRequest *req, NSData *data, id del) {
    note(req, data, 'U');
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, id))o_upd)(self, _cmd, req, data, del);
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
    gWin.userInteractionEnabled = NO;
    gWin.rootViewController = [UIViewController new];
    gWin.rootViewController.view.userInteractionEnabled = NO;
    [gWin makeKeyAndVisible];

    gEspView = [[ESPView alloc] initWithFrame:gWin.bounds];
    gEspView.backgroundColor = UIColor.clearColor;
    gEspView.userInteractionEnabled = NO;
    [gWin.rootViewController.view addSubview:gEspView];

    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 150, gWin.bounds.size.width - 20, 40)];
    gStatus.numberOfLines = 0;
    gStatus.backgroundColor = [UIColor colorWithWhite:0 alpha:0.7];
    gStatus.textColor = UIColor.greenColor;
    gStatus.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    gStatus.text = @"...";
    gStatus.userInteractionEnabled = NO;
    [gWin.rootViewController.view addSubview:gStatus];

    gMenuOrigin = CGPointMake(10, 230);
    gMenuTarget = [PGM new];
    gMenuWin = [[UIWindow alloc] initWithWindowScene:sc];
    gMenuWin.windowLevel = UIWindowLevelAlert + 101;
    gMenuWin.backgroundColor = UIColor.clearColor;
    gMenuWin.frame = CGRectMake(gMenuOrigin.x, gMenuOrigin.y, 44, 44);
    gMenuWin.rootViewController = [UIViewController new];
    gMenuWin.hidden = NO;

    UIButton *m = [UIButton buttonWithType:UIButtonTypeSystem];
    m.frame = CGRectMake(0, 0, 44, 44);
    m.backgroundColor = [UIColor colorWithWhite:0 alpha:0.8];
    [m setTitle:@"M" forState:UIControlStateNormal];
    [m setTitleColor:UIColor.greenColor forState:UIControlStateNormal];
    [m addTarget:gMenuTarget action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
    [gMenuWin.rootViewController.view addSubview:m];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:gMenuTarget action:@selector(pan:)];
    [m addGestureRecognizer:pan];

    gPanel = [[UIView alloc] initWithFrame:CGRectMake(44, 0, 170, 146)];
    gPanel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gPanel.hidden = YES;
    [gMenuWin.rootViewController.view addSubview:gPanel];

    gEspLabel = [[UILabel alloc] initWithFrame:CGRectMake(10, 10, 80, 24)];
    gEspLabel.text = @"ESP";
    gEspLabel.textColor = gEsp ? [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0]
                               : [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    gEspLabel.font = [UIFont systemFontOfSize:13];
    [gPanel addSubview:gEspLabel];

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(90, 6, 51, 31)];
    sw.on = gEsp;
    sw.onTintColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0];
    sw.tintColor = [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    [sw addTarget:gMenuTarget action:@selector(espChanged:) forControlEvents:UIControlEventValueChanged];
    [gPanel addSubview:sw];

    refresh();
    [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *t) { refresh(); }];
}

__attribute__((constructor)) static void start(void) {
    loadTok();
    hookAttest();
    installNetHooks();
    tryPatch();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
    [NSTimer scheduledTimerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *t) { drawESP(); }];
}
