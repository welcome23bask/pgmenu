#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>

typedef struct { float x, y, z; } V3;

static UIWindow *gOverlay, *gMenuWin;
static UIView *gPanel, *gEspView;
static UILabel *gEspLabel, *gAimLabel;
static BOOL gEsp = NO, gAim = NO, gMenuOpen = NO;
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
- (void)aimChanged:(UISwitch *)sw {
    gAim = sw.isOn;
    dispatch_async(dispatch_get_main_queue(), ^{
        gAimLabel.textColor = gAim ? [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0]
                                   : [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    });
    logLine([NSString stringWithFormat:@"aim=%d", gAim]);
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

static void *gCamCls, *gTrCls, *gV3Cls, *gPlCls, *gBoolCls, *gBoundsCls, *gDmgCls;
static void *gGetMain, *gW2S, *gGetPos, *gInvoke, *gGetTransform, *gRotate3, *gInvPt;
static void *gPvCls, *gMIsMine, *gGetBounds, *gTcCls, *gMIsEnemyTo, *gMIsDead;
static void *gTeamCtrl;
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
    gRotate3 = methodOn(gTrCls, "Rotate", 3);
    gInvPt   = methodOn(gTrCls, "InverseTransformPoint", 1);
    return (gGetMain && gW2S && gGetPos);
}

static void resolveMisc(void) {
    if (gMiscResolved) return;
    gMiscResolved = YES;
    gBoolCls   = findClass("System", "Boolean");
    gBoundsCls = findClass("UnityEngine", "Bounds");
    gPvCls     = findClassAny("PhotonView");
    gTcCls     = findClass("", "TeamController");
    gDmgCls    = findClass("", "PlayerDamageable");
    if (gPvCls) gMIsMine = methodOn(gPvCls, "get_isMine", 0);
    if (gDmgCls) {
        gMIsEnemyTo = methodOn(gDmgCls, "IsEnemyTo", 1);
        gMIsDead    = methodOn(gDmgCls, "IsDead", 0);
    }
    void *compCls = findClass("UnityEngine", "Component");
    if (compCls) gGetTransform = methodOn(compCls, "get_transform", 0);
    logLine([NSString stringWithFormat:@"misc dmg=%p enemy=%p dead=%p rot=%p inv=%p gt=%p",
             gDmgCls, gMIsEnemyTo, gMIsDead, gRotate3, gInvPt, gGetTransform]);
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

static void *findTeamController(void) {
    if (gTeamCtrl && *(void **)gTeamCtrl == gTcCls) return gTeamCtrl;
    gTeamCtrl = NULL;
    if (!gTcCls) return NULL;
    void *clsType = dlsym(RTLD_DEFAULT, "il2cpp_class_get_type");
    void *typeObj = dlsym(RTLD_DEFAULT, "il2cpp_type_get_object");
    void *objCls  = findClass("UnityEngine", "Object");
    void *ty = NULL, *to = NULL, *tc = NULL;
    void *exc = NULL;
    if (clsType && typeObj) {
        ty = ((void *(*)(void *))clsType)(gTcCls);
        if (ty) to = ((void *(*)(void *))typeObj)(ty);
    }
    if (to && objCls) {
        void *m2 = methodOn(objCls, "FindObjectOfType", 2);
        if (m2) {
            uint8_t inc = 1;
            void *a[2] = { to, &inc };
            exc = NULL;
            void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(m2, NULL, a, &exc);
            if (r && !exc && *(void **)r == gTcCls) tc = r;
        }
    }
    if (!tc) return NULL;
    gTeamCtrl = tc;
    return tc;
}

static int listSize(void *list) {
    if (!list) return -1;
    int32_t sz = *(int32_t *)((char *)list + 0x18);
    return (sz < 0 || sz > 512) ? -1 : sz;
}

static int inList(void *list, void *p) {
    if (!list || !p) return 0;
    int32_t sz = *(int32_t *)((char *)list + 0x18);
    void *arr  = *(void **)((char *)list + 0x10);
    if (sz <= 0 || !arr || sz > 512) return 0;
    void **it = (void **)((char *)arr + 0x20);
    for (int i = 0; i < sz; i++) if (it[i] == p) return 1;
    return 0;
}

/* 0 = unknown, 1 = teammate, 2 = enemy */
static int gTeamOf[64], gDeadOf[64], gMyTeam, gMeIdx = -1, gListSz = -1, gRefTick = -9999;
static void *gMeTr, *gMeDmg;

static void refreshState(void **items, int32_t sz) {
    if (gListSz == sz && (gTick - gRefTick) < 15) return;
    gListSz = sz;
    gRefTick = gTick;
    gMeIdx = -1;
    gMeTr = NULL;
    gMeDmg = NULL;

    for (int i = 0; i < sz && i < 64; i++) {
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
        if (isMineOf(p)) {
            gMeIdx = i;
            gMeTr  = *(void **)((char *)p + 0x488);
            gMeDmg = *(void **)((char *)p + 0x778);
            break;
        }
    }

    void *tc = (gMIsEnemyTo && gMeDmg) ? NULL : findTeamController();
    void *l1 = tc ? *(void **)((char *)tc + 0x20) : NULL;
    void *l2 = tc ? *(void **)((char *)tc + 0x28) : NULL;
    void *t1 = tc ? *(void **)((char *)tc + 0x30) : NULL;
    void *t2 = tc ? *(void **)((char *)tc + 0x38) : NULL;
    int l1n = listSize(l1), l2n = listSize(l2), t1n = listSize(t1), t2n = listSize(t2);
    int myTeamRaw = 0;

    for (int i = 0; i < sz && i < 64; i++) {
        gTeamOf[i] = 0;
        gDeadOf[i] = 0;
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;

        if (gMIsDead) {
            void *d = *(void **)((char *)p + 0x778);
            if (d) {
                void *exc = NULL;
                void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gMIsDead, d, NULL, &exc);
                if (r && !exc && readBool(r)) gDeadOf[i] = 1;
            }
        }

        if (gMIsEnemyTo && gMeDmg) {
            void *exc = NULL;
            void *a[1] = { p };
            void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gMIsEnemyTo, gMeDmg, a, &exc);
            if (r && !exc) gTeamOf[i] = readBool(r) ? 2 : 1;
            else gTeamOf[i] = 0;
        } else {
            int raw = 0;
            if (l1n > 0 && inList(l1, p)) raw = 1;
            else if (l2n > 0 && inList(l2, p)) raw = 2;
            else if (t1n > 0 || t2n > 0) {
                void *nst = *(void **)((char *)p + 0x790);
                if (nst) {
                    if (inList(t1, nst)) raw = 1;
                    else if (inList(t2, nst)) raw = 2;
                }
            }
            if (i == gMeIdx) myTeamRaw = raw;
            gTeamOf[i] = raw;
        }
    }
    if (!(gMIsEnemyTo && gMeDmg)) {
        for (int i = 0; i < sz && i < 64; i++) {
            if (gTeamOf[i] == 0) continue;
            gTeamOf[i] = (myTeamRaw > 0 && gTeamOf[i] == myTeamRaw) ? 1 : 2;
        }
        gMyTeam = myTeamRaw;
    } else {
        gMyTeam = 0;
    }
}

static void drawESP(void) {
    gTick++;
    if (!gEsp && !gAim) {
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

    int32_t sz = *(int32_t *)((char *)list + 0x18);
    void *arr  = *(void **)((char *)list + 0x10);
    if (sz <= 0 || !arr) return;
    int32_t cap = *(int32_t *)((char *)arr + 0x18);
    if (cap > 0 && sz > cap) sz = cap;
    if (sz > 64) sz = 64;
    void **items = (void **)((char *)arr + 0x20);

    refreshState(items, sz);

    void *exc = NULL;
    void *cam = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetMain, NULL, NULL, &exc);
    if (!cam || exc) return;
    if (gCamCls && *(void **)cam != gCamCls) return;

    CGRect vb = gEspView.bounds;
    CGFloat sc = UIScreen.mainScreen.scale;
    if (sc < 1) sc = 1;
    float cxs = vb.size.width * 0.5f, cys = vb.size.height * 0.5f;
    float fov = vb.size.height * 0.35f;
    float fov2 = fov * fov;

    int n = 0, nEnemy = 0, nDead = 0;
    float bestD = 1e12f;
    V3 bestPos = { 0, 0, 0 };
    BOOL haveTarget = NO;

    for (int i = 0; i < sz && (n < 32 || gAim); i++) {
        if (i == gMeIdx) continue;
        if (gTeamOf[i] == 1) continue;      /* teammate */
        if (gDeadOf[i]) { nDead++; continue; }
        if (gTeamOf[i] == 2) nEnemy++;
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
        void *tr = *(void **)((char *)p + 0x488);
        if (!tr || (gTrCls && *(void **)tr != gTrCls)) continue;

        float cx = 0, top = 0, bot = 0, wRatio = 0.55f;
        float sxAim = 0, syAim = 0;
        BOOL haveScreen = NO;
        int src = 0;
        V3 c, e;
        void *col = *(void **)((char *)p + 0x1B8);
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
                        sxAim = ts.x / sc; syAim = vb.size.height - ts.y / sc;
                        haveScreen = YES;
                        float r = e.x / e.y;
                        if (r > 0.15f && r < 1.5f) wRatio = r;
                        src = 3;
                    }
                }
            }
        }
        V3 aimPos = { 0, 0, 0 };
        BOOL haveAim = NO;
        if (src == 3) {
            void *hcol = *(void **)((char *)p + 0x1C0);
            V3 hc, he;
            if (hcol && boundsOf(hcol, &hc, &he)) {
                aimPos = hc;
                haveAim = YES;
                V3 hw = { hc.x, hc.y + he.y, hc.z };
                void *ah[1] = { &hw };
                exc = NULL;
                void *sh = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, ah, &exc);
                if (sh && !exc) {
                    V3 hs = readV3(sh);
                    if (hs.z > 0.001f) {
                        if (hs.y / sc > top) top = hs.y / sc;
                        sxAim = hs.x / sc; syAim = vb.size.height - hs.y / sc;
                    }
                }
            }
            if (!haveAim) { aimPos.x = c.x; aimPos.y = c.y + e.y; aimPos.z = c.z; haveAim = YES; }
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
            sxAim = cx; syAim = vb.size.height - top;
            haveScreen = YES;
            aimPos = base; haveAim = YES;
        }

        if (gAim && haveAim && haveScreen) {
            float dx = sxAim - cxs, dy = syAim - cys;
            float d2 = dx * dx + dy * dy;
            if (d2 < fov2 && d2 < bestD) { bestD = d2; bestPos = aimPos; haveTarget = YES; }
        }

        if (gEsp && n < 32) {
            if (top < bot) { float t = top; top = bot; bot = t; }
            float h = top - bot;
            if (h < 12) h = 12;
            float w = h * wRatio;
            gBoxes[n++] = CGRectMake(cx - w * 0.5f, vb.size.height - top, w, h);
        }
    }
    gBoxCount = gEsp ? n : 0;

    if (gAim && haveTarget && gRotate3 && gInvPt && gGetTransform && gMeTr) {
        exc = NULL;
        void *camTr = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetTransform, cam, NULL, &exc);
        if (camTr && !exc) {
            void *a1[1] = { &bestPos };
            exc = NULL;
            void *lv = ((void *(*)(void *, void *, void **, void **))gInvoke)(gInvPt, camTr, a1, &exc);
            if (lv && !exc) {
                V3 v = readV3(lv);
                float yaw   = atan2f(v.z, v.x) * 57.29578f;
                float dist  = sqrtf(v.x * v.x + v.z * v.z);
                float pitch = atan2f(v.y, dist) * 57.29578f;
                float px = -pitch, py = 0.0f, pz = 0.0f;
                void *ap[3] = { &px, &py, &pz };
                exc = NULL;
                ((void *(*)(void *, void *, void **, void **))gInvoke)(gRotate3, camTr, ap, &exc);
                float rx = 0.0f, ry = -(yaw - 90.0f), rz = 0.0f;
                void *ar[3] = { &rx, &ry, &rz };
                void *exc2 = NULL;
                ((void *(*)(void *, void *, void **, void **))gInvoke)(gRotate3, gMeTr, ar, &exc2);
                if ((gTick % 30) == 0)
                    logLine([NSString stringWithFormat:@"aim pitch=%.1f yaw=%.1f d=%.0f e1=%p e2=%p",
                             pitch, yaw, sqrtf(bestD), exc, exc2]);
            }
        }
    }

    if ((gTick % 30) == 0)
        logLine([NSString stringWithFormat:@"esp n=%d sz=%d me=%d en=%d dead=%d tgt=%d",
                 gBoxCount, sz, gMeIdx, nEnemy, nDead, haveTarget]);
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

    gAimLabel = [[UILabel alloc] initWithFrame:CGRectMake(10, 50, 80, 24)];
    gAimLabel.text = @"AIM";
    gAimLabel.textColor = [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    gAimLabel.font = [UIFont systemFontOfSize:13];
    [gPanel addSubview:gAimLabel];

    UISwitch *sw2 = [[UISwitch alloc] initWithFrame:CGRectMake(90, 46, 51, 31)];
    sw2.on = gAim;
    sw2.onTintColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0];
    sw2.tintColor = [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    [sw2 addTarget:gMenuTarget action:@selector(aimChanged:) forControlEvents:UIControlEventValueChanged];
    [gPanel addSubview:sw2];
}

__attribute__((constructor)) static void start(void) {
    hookAttest();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
    [NSTimer scheduledTimerWithTimeInterval:1.0 / 30.0 repeats:YES block:^(NSTimer *t) { drawESP(); }];
}
