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

static void *findClassAny(const char *name) {
    void *c = findClass("", name);
    if (!c) c = findClass("Photon", name);
    if (!c) c = findClass("Photon.Pun", name);
    if (!c) c = findClass("Photon.Realtime", name);
    return c;
}

static void *methodOn(void *cls, const char *name, int argc) {
    void *mf = dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
    void *par = dlsym(RTLD_DEFAULT, "il2cpp_class_get_parent");
    void *c = cls;
    for (int i = 0; i < 10 && c && mf; i++) {
        void *m = ((void *(*)(void *, const char *, int))mf)(c, name, argc);
        if (m) return m;
        c = par ? ((void *(*)(void *))par)(c) : NULL;
    }
    return NULL;
}

static NSString *fnameStr(const char *nm) {
    if (!nm) return @"?";
    NSString *s = [NSString stringWithUTF8String:nm];
    return s ?: [NSString stringWithFormat:@"<%s>", nm];
}

static void logFields(void *cls, const char *tag) {
    void *getf = dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    void *fname = dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    void *foff = dlsym(RTLD_DEFAULT, "il2cpp_field_get_offset");
    if (!getf || !fname || !cls) { logLine([NSString stringWithFormat:@"flds %s: none", tag]); return; }
    void *it = NULL;
    NSMutableString *s = [NSMutableString stringWithFormat:@"flds %s:", tag];
    for (int i = 0; i < 40; i++) {
        void *f = ((void *(*)(void *, void **))getf)(cls, &it);
        if (!f) break;
        const char *nm = ((const char *(*)(void *))fname)(f);
        int off = foff ? ((int (*)(void *))foff)(f) : -1;
        [s appendFormat:@" %@@0x%x", fnameStr(nm), off];
    }
    logLine(s);
}

static void *gListField;

static void *getList(void) {
    if (!gListField) {
        void *cls = findClass("", "丐丑丟丐丘丏丄丏丙");
        void *fld_from = dlsym(RTLD_DEFAULT, "il2cpp_class_get_field_from_name");
        if (!cls || !fld_from) return NULL;
        gListField = ((void *(*)(void *, const char *))fld_from)(cls, "下不丏丞下三丗与业");
        if (!gListField) return NULL;
    }
    void *fld_static = dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    if (!fld_static) return NULL;
    void *val = NULL;
    ((void (*)(void *, void *))fld_static)(gListField, &val);
    return val;
}

static void *gCamCls, *gTrCls, *gV3Cls, *gPlCls, *gBoolCls, *gIntCls, *gBoundsCls;
static void *gGetMain, *gW2S, *gGetPos, *gInvoke;
static void *gPvCls, *gMIsMine, *gGetEnabled, *gGetGO, *gGetActive, *gGetBounds;
static BOOL gMiscResolved;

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

static void resolveMisc(void) {
    if (gMiscResolved) return;
    gMiscResolved = YES;
    gBoolCls   = findClass("System", "Boolean");
    gIntCls    = findClass("System", "Int32");
    gBoundsCls = findClass("UnityEngine", "Bounds");
    gPvCls     = findClassAny("PhotonView");
    gGetEnabled = methodOn(findClass("UnityEngine", "Behaviour"), "get_enabled", 0);
    gGetGO      = methodOn(findClass("UnityEngine", "Component"), "get_gameObject", 0);
    gGetActive  = methodOn(findClass("UnityEngine", "GameObject"), "get_activeInHierarchy", 0);
    if (gPvCls) gMIsMine = methodOn(gPvCls, "get_isMine", 0);
    logLine([NSString stringWithFormat:@"misc pv=%p mine=%p en=%p go=%p act=%p bnd=%p",
             gPvCls, gMIsMine, gGetEnabled, gGetGO, gGetActive, gBoundsCls]);
    if (gPlCls) logFields(gPlCls, "PMC");
}

static V3 readV3(void *o) {
    if (o && gV3Cls && *(void **)o == gV3Cls) return *(V3 *)((char *)o + 0x10);
    return o ? *(V3 *)o : (V3){0, 0, 0};
}
static BOOL readBool(void *o) {
    if (!o) return NO;
    if (gBoolCls && *(void **)o == gBoolCls) return *(uint8_t *)((char *)o + 0x10) != 0;
    return *(uint8_t *)o != 0;
}

static BOOL isMineOf(void *p) {
    if (!gMIsMine) return NO;
    void *pv = *(void **)((char *)p + 0x4D0);
    if (!pv || (gPvCls && *(void **)pv != gPvCls)) return NO;
    void *exc = NULL;
    void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gMIsMine, pv, NULL, &exc);
    return (!exc && r) ? readBool(r) : NO;
}

/* 1 = on, 0 = off, -1 = unknown */
static int enabledOf(void *comp) {
    if (!comp || !gGetEnabled) return -1;
    void *exc = NULL;
    void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetEnabled, comp, NULL, &exc);
    if (!r || exc) return -1;
    BOOL on = readBool(r);
    if (gGetGO && gGetActive) {
        exc = NULL;
        void *go = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetGO, comp, NULL, &exc);
        if (go && !exc) {
            exc = NULL;
            void *a = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetActive, go, NULL, &exc);
            if (a && !exc) on = on && readBool(a);
        }
    }
    return on ? 1 : 0;
}

static BOOL boundsOf(void *col, V3 *c, V3 *e) {
    if (!col) return NO;
    if (!gGetBounds) gGetBounds = methodOn(*(void **)col, "get_bounds", 0);
    if (!gGetBounds) return NO;
    void *exc = NULL;
    void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetBounds, col, NULL, &exc);
    if (!r || exc) return NO;
    float *b = (gBoundsCls && *(void **)r == gBoundsCls) ? (float *)((char *)r + 0x10) : (float *)r;
    c->x = b[0]; c->y = b[1]; c->z = b[2];
    e->x = b[3]; e->y = b[4]; e->z = b[5];
    return (e->y > 0.001f && e->y < 100000.0f);
}

static int gAlly[64], gEnemy[64], gMeIdx = -1, gListSz = -1, gRefTick = -9999;

static void refreshState(void **items, int32_t sz) {
    if (gListSz == sz && (gTick - gRefTick) < 15) return;
    gListSz = sz;
    gRefTick = gTick;
    gMeIdx = -1;
    for (int i = 0; i < sz && i < 64; i++) {
        gAlly[i] = -1;
        gEnemy[i] = -1;
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
        gEnemy[i] = enabledOf(*(void **)((char *)p + 0x1E8));   /* enemyOutlineEffect */
        gAlly[i]  = enabledOf(*(void **)((char *)p + 0x1F0));   /* allyOutlineEffect  */
        if (gMeIdx < 0 && isMineOf(p)) gMeIdx = i;
    }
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
    resolveMisc();

    int32_t sz = *(int32_t *)((char *)list + 0x18);   /* List._size  */
    void *arr  = *(void **)((char *)list + 0x10);     /* List._items (Il2CppArray) */
    if (sz <= 0 || !arr) return;
    int32_t cap = *(int32_t *)((char *)arr + 0x18);   /* array max_length */
    if (cap > 0 && sz > cap) sz = cap;
    if (sz > 64) sz = 64;
    void **items = (void **)((char *)arr + 0x20);     /* elements after 0x20 header */

    refreshState(items, sz);

    void *exc = NULL;
    void *cam = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetMain, NULL, NULL, &exc);
    if (!cam || exc) return;
    if (gCamCls && *(void **)cam != gCamCls) return;

    CGRect vb = gEspView.bounds;
    CGFloat sc = UIScreen.mainScreen.scale;
    if (sc < 1) sc = 1;
    int n = 0;
    for (int i = 0; i < sz && n < 32; i++) {
        if (i == gMeIdx) continue;
        if (gAlly[i] == 1 && gEnemy[i] != 1) continue;   /* teammate */
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
        void *tr = *(void **)((char *)p + 0x488);
        if (!tr || (gTrCls && *(void **)tr != gTrCls)) continue;

        float cx = 0, top = 0, bot = 0, wRatio = 0.55f;
        int src = 0;
        V3 c, e;
        void *col = *(void **)((char *)p + 0x1B8);       /* _bodyAimCollider */
        if (boundsOf(col, &c, &e)) {
            V3 tw = { c.x, c.y + e.y, c.z };
            V3 bw = { c.x, c.y - e.y, c.z };
            void *at[1] = { &tw }, *ab[1] = { &bw };
            exc = NULL;
            void *st = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, at, &exc);
            if (st && !exc) {
                V3 ts = readV3(st);
                exc = NULL;
                void *sb = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, ab, &exc);
                if (sb && !exc) {
                    V3 bs = readV3(sb);
                    if (ts.z > 0.001f && bs.z > 0.001f) {
                        top = ts.y / sc; bot = bs.y / sc; cx = ts.x / sc;
                        float r = e.x / e.y;
                        if (r > 0.15f && r < 1.5f) wRatio = r;
                        src = 3;
                    }
                }
            }
        }
        if (src == 0) {
            exc = NULL;
            void *rf = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetPos, tr, NULL, &exc);
            if (!rf || exc) continue;
            V3 base = readV3(rf);
            void *a[1] = { &base };
            exc = NULL;
            void *sf = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, a, &exc);
            if (!sf || exc) continue;
            V3 fs = readV3(sf);
            if (fs.z <= 0.001f) continue;
            cx = fs.x / sc; top = fs.y / sc; bot = top;
            void *hd = *(void **)((char *)p + 0x540);
            if (hd && (!gTrCls || *(void **)hd == gTrCls)) {
                exc = NULL;
                void *rh = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetPos, hd, NULL, &exc);
                if (rh && !exc) {
                    V3 head = readV3(rh);
                    void *ah[1] = { &head };
                    exc = NULL;
                    void *sh = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, ah, &exc);
                    if (sh && !exc) {
                        V3 hs = readV3(sh);
                        if (hs.z > 0.001f && fabsf(hs.y / sc - top) > 4.0f) {
                            top = hs.y / sc; cx = (cx + hs.x / sc) * 0.5f; src = 1;
                        }
                    }
                }
            }
            if (src == 0) {
                V3 up = { base.x, base.y + 1.8f, base.z };
                void *au[1] = { &up };
                exc = NULL;
                void *su = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, au, &exc);
                if (su && !exc) {
                    V3 us = readV3(su);
                    if (us.z > 0.001f && fabsf(us.y / sc - top) > 2.0f) { top = us.y / sc; src = 2; }
                }
            }
        }
        if (i == 0 && (gTick % 30) == 0)
            logLine([NSString stringWithFormat:@"p0 col=%p src=%d top=%.0f bot=%.0f en=%d al=%d",
                     col, src, top, bot, gEnemy[0], gAlly[0]]);

        if (top < bot) { float t = top; top = bot; bot = t; }
        float h = top - bot;
        if (h < 12) h = 12;
        float w = h * wRatio;
        gBoxes[n++] = CGRectMake(cx - w * 0.5f, vb.size.height - top, w, h);
    }
    gBoxCount = n;
    if ((gTick % 30) == 0)
        logLine([NSString stringWithFormat:@"esp n=%d sz=%d me=%d", n, sz, gMeIdx]);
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
    [NSTimer scheduledTimerWithTimeInterval:1.0 / 30.0 repeats:YES block:^(NSTimer *t) { drawESP(); }];
}
