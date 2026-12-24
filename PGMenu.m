#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>

typedef struct { float x, y, z; } V3;

static UIWindow *gOverlay, *gMenuWin;
static UIView *gPanel, *gEspView;
static UILabel *gEspLabel;
static BOOL gEsp = NO, gMenuOpen = NO;
static CGPoint gMenuPos;
static CGRect gBoxes[32];
static int gBoxCount, gTick;

static void logLine(NSString *s) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"hook.log"];
    NSString *old = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if (old.length > 8000) old = [old substringFromIndex:old.length - 8000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

@interface ESPView : UIView
@end
@implementation ESPView
- (void)drawRect:(CGRect)r {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;
    CGContextSetLineWidth(ctx, 2.0);
    CGContextSetStrokeColorWithColor(ctx, [UIColor colorWithRed:1.0 green:0.2 blue:0.2 alpha:1.0].CGColor);
    for (int i = 0; i < gBoxCount; i++) CGContextStrokeRect(ctx, gBoxes[i]);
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
        gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, open ? 214 : 44, open ? 146 : 44);
    });
}
- (void)pan:(UIPanGestureRecognizer *)g {
    CGPoint t = [g translationInView:nil];
    gMenuPos.x += t.x;
    gMenuPos.y += t.y;
    gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, gMenuOpen ? 214 : 44, gMenuOpen ? 146 : 44);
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

#pragma mark - App Attest bypass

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
    method_setImplementation(m, imp_implementationWithBlock(^BOOL(id _self) { return NO; }));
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

static void *gCamCls, *gTrCls, *gV3Cls, *gPlCls;
static void *gGetMain, *gW2S, *gGetPos, *gInvoke;

static BOOL resolveESP(void) {
    if (gGetMain && gW2S && gGetPos) return YES;
    gCamCls = findClass("UnityEngine", "Camera");
    gTrCls  = findClass("UnityEngine", "Transform");
    gV3Cls  = findClass("UnityEngine", "Vector3");
    gPlCls  = findClass("", "Player_move_c");
    void *mf = dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
    gInvoke  = dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!gCamCls || !gTrCls || !mf || !gInvoke) return NO;
    gGetMain = ((void *(*)(void *, const char *, int))mf)(gCamCls, "get_main", 0);
    gW2S     = ((void *(*)(void *, const char *, int))mf)(gCamCls, "WorldToScreenPoint", 1);
    gGetPos  = ((void *(*)(void *, const char *, int))mf)(gTrCls, "get_position", 0);
    return (gGetMain && gW2S && gGetPos);
}

/* value-type returns are boxed: [klass][monitor][x][y][z] */
static V3 readV3(void *o) {
    if (o && gV3Cls && *(void **)o == gV3Cls) return *(V3 *)((char *)o + 0x10);
    return o ? *(V3 *)o : (V3){0, 0, 0};
}

static void drawESP(void) {
    gTick++;
    if (!gEsp) {
        if (gBoxCount) {
            gBoxCount = 0;
            dispatch_async(dispatch_get_main_queue(), ^{ [gEspView setNeedsDisplay]; });
        }
        return;
    }
    void *att = dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");
    void *dg  = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    if (att && dg) ((void *(*)(void *))att)(((void *(*)(void))dg)());

    void *list = getList();
    if (!list || !resolveESP()) return;

    int32_t sz = *(int32_t *)((char *)list + 0x18);   /* List._size  */
    void *arr  = *(void **)((char *)list + 0x10);     /* List._items (Il2CppArray) */
    if (sz <= 0 || !arr) return;
    int32_t cap = *(int32_t *)((char *)arr + 0x18);   /* array max_length */
    if (cap > 0 && sz > cap) sz = cap;
    if (sz > 64) sz = 64;
    void **items = (void **)((char *)arr + 0x20);     /* elements start after 0x20 header */

    void *exc = NULL;
    void *cam = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetMain, NULL, NULL, &exc);
    if (!cam || exc) return;
    if (gCamCls && *(void **)cam != gCamCls) return;

    CGRect vb = gEspView.bounds;
    CGFloat sc = UIScreen.mainScreen.scale;
    if (sc < 1) sc = 1;
    int n = 0;
    for (int i = 0; i < sz && n < 32; i++) {
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
        void *tr = *(void **)((char *)p + 0x488);     /* myPlayerTransform */
        if (!tr || (gTrCls && *(void **)tr != gTrCls)) continue;
        exc = NULL;
        void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetPos, tr, NULL, &exc);
        if (!r || exc) continue;
        V3 pos = readV3(r);
        void *a[1] = { &pos };
        exc = NULL;
        void *s = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, a, &exc);
        if (!s || exc) continue;
        V3 sp = readV3(s);
        if (sp.z <= 0.05f) continue;
        float px = sp.x / sc, py = sp.y / sc;         /* pixels -> points */
        float h = 1400.0f / sp.z;
        if (h < 8) h = 8;
        if (h > 220) h = 220;
        float w = h * 0.45f;
        gBoxes[n++] = CGRectMake(px - w / 2, vb.size.height - py - h / 2, w, h);
        if (n == 1 && (gTick % 10) == 0)
            logLine([NSString stringWithFormat:@"first sp=%.0f %.0f %.1f -> %.0f %.0f view=%.0fx%.0f",
                     sp.x, sp.y, sp.z, px, py, vb.size.width, vb.size.height]);
    }
    gBoxCount = n;
    if ((gTick % 10) == 0) logLine([NSString stringWithFormat:@"esp n=%d sz=%d", n, sz]);
    dispatch_async(dispatch_get_main_queue(), ^{ [gEspView setNeedsDisplay]; });
}

#pragma mark - UI

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static int gBuildTries;

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (!sc) {
        if (gBuildTries++ < 60)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ build(); });
        return;
    }
    gOverlay = [[UIWindow alloc] initWithWindowScene:sc];
    gOverlay.windowLevel = UIWindowLevelAlert + 100;
    gOverlay.backgroundColor = UIColor.clearColor;
    gOverlay.userInteractionEnabled = NO;
    gOverlay.rootViewController = [UIViewController new];
    gOverlay.rootViewController.view.userInteractionEnabled = NO;
    [gOverlay makeKeyAndVisible];

    gEspView = [[ESPView alloc] initWithFrame:gOverlay.bounds];
    gEspView.backgroundColor = UIColor.clearColor;
    gEspView.userInteractionEnabled = NO;
    gEspView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [gOverlay.rootViewController.view addSubview:gEspView];

    gMenuPos = CGPointMake(10, 230);
    gMenuTarget = [PGM new];
    gMenuWin = [[UIWindow alloc] initWithWindowScene:sc];
    gMenuWin.windowLevel = UIWindowLevelAlert + 101;
    gMenuWin.backgroundColor = UIColor.clearColor;
    gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, 44, 44);
    gMenuWin.rootViewController = [UIViewController new];
    gMenuWin.hidden = NO;

    UIButton *m = [UIButton buttonWithType:UIButtonTypeSystem];
    m.frame = CGRectMake(0, 0, 44, 44);
    m.backgroundColor = [UIColor colorWithWhite:0 alpha:0.8];
    [m setTitle:@"M" forState:UIControlStateNormal];
    [m setTitleColor:UIColor.greenColor forState:UIControlStateNormal];
    [m addTarget:gMenuTarget action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
    [gMenuWin.rootViewController.view addSubview:m];
    [m addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:gMenuTarget action:@selector(pan:)]];

    gPanel = [[UIView alloc] initWithFrame:CGRectMake(44, 0, 170, 146)];
    gPanel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gPanel.hidden = YES;
    [gMenuWin.rootViewController.view addSubview:gPanel];

    gEspLabel = [[UILabel alloc] initWithFrame:CGRectMake(10, 10, 80, 24)];
    gEspLabel.text = @"ESP";
    gEspLabel.textColor = [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    gEspLabel.font = [UIFont systemFontOfSize:13];
    [gPanel addSubview:gEspLabel];

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(90, 6, 51, 31)];
    sw.on = gEsp;
    sw.onTintColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0];
    sw.tintColor = [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    [sw addTarget:gMenuTarget action:@selector(espChanged:) forControlEvents:UIControlEventValueChanged];
    [gPanel addSubview:sw];
}

__attribute__((constructor)) static void start(void) {
    hookAttest();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
    [NSTimer scheduledTimerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *t) { drawESP(); }];
}
