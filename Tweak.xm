/* ============================================================
   彩云天气 Pro 去广告 + 会员解锁
   Bundle: net.colorfulclouds.app.pro   (7.63.4 / build 11)
   设备：iPhone 13 Pro Max / iOS 15.1.1 / rootless + RootHide

   ── 广告 ───────────────────────────────────────────────
   1. 开屏：CYADLaunchViewController 不请求不展示，viewDidAppear 立刻 skipOut
   2. 「我的」页推广行：cellForRow 识别到推广 cell 后，把该 index path
      记进 adRows，heightForRow 里返回 0 —— 行是**真塌陷**，不是隐藏
      （隐藏 contentView 会留一个空 cell，这是历史踩过的坑，别再这么干）
   3. 广告工厂：CYADFactory 不产出实例

   ── 会员 ───────────────────────────────────────────────
   CYUserManager +isVIP/+isSVIP 恒 YES
   CYUser 各类 vip 标志位恒 YES，到期时间拉到 2100，到期文案 2099.12.31

   ── Frida 侧踩过的三个坑（写 tweak 时同样适用）──────────
   * ObjC 类对象 / ObjC.Method 都是 proxy，**不能挂自定义属性**，
     否则 `cannot set property` 会让整段 hook 静默失效 → 用普通对象记状态
   * 私有 ivar 不能用 KVC 读（valueForKey:），会抛 NSException → abort
   * Interceptor.replace 后再 NativeFunction 调原地址 = 无限递归 → 崩
     正解：method_setImplementation / ObjC.implement 换实现，保留原 IMP 指针
   ============================================================ */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>

#define CY_LOG(fmt, ...) do { \
    NSLog(@"[CaiyunAdFree] " fmt, ##__VA_ARGS__); \
    CYFileLog([NSString stringWithFormat:fmt, ##__VA_ARGS__]); \
} while (0)

/* 写文件日志，方便事后验证（NSLog 在 release 里常被过滤） */
static void CYFileLog(NSString *msg) {
    static NSString *path = @"/var/mobile/Library/Logs/CaiyunAdFree.log";
    static dispatch_queue_t q;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        q = dispatch_queue_create("com.doimty.caiyunadfree.log", DISPATCH_QUEUE_SERIAL);
        [[NSFileManager defaultManager] createDirectoryAtPath:
            [path stringByDeletingLastPathComponent]
            withIntermediateDirectories:YES attributes:nil error:NULL];
    });
    NSString *line = [NSString stringWithFormat:@"%@ %@\n",
                      [NSDate date], msg];
    dispatch_async(q, ^{
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!fh) {
            [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        } else {
            [fh seekToEndOfFile];
            [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    });
}

/* ------------------------------------------------------------------
   按「类名后缀」找类。
   Swift 类的运行时名是 _TtC17ColorfulCloudsPro24CYConfigureViewController，
   CYFindClass(@"ColorfulCloudsPro.CYConfigureViewController") 找不到它；
   Frida 桥显示的 ColorfulCloudsPro.Xxx 是 demangle 之后的名字。
   所以统一走 class list 扫描，ObjC / Swift 都能命中。
   ------------------------------------------------------------------ */
static Class CYFindClass(NSString *suffix) {
    if (!suffix.length) return Nil;
    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return Nil;
    Class *buf = (Class *)malloc(sizeof(Class) * count);
    if (!buf) return Nil;
    count = objc_getClassList(buf, count);
    Class hit = Nil;
    for (int i = 0; i < count; i++) {
        const char *n = class_getName(buf[i]);
        if (!n) continue;
        NSString *name = [NSString stringWithUTF8String:n];
        if (name.length < suffix.length) continue;
        if ([name hasSuffix:suffix]) { hit = buf[i]; break; }
    }
    free(buf);
    return hit;
}

static const double kFarFuture = 4102444800.0;   /* 2100-01-01 UTC */
static NSString *const kFarDate = @"2099.12.31";

static NSString *CYShortName(NSString *name) {
    if ([name hasPrefix:@"ColorfulCloudsPro."]) {
        return [name substringFromIndex:@"ColorfulCloudsPro.".length];
    }
    return name;
}

/* ---------------- 通用 IMP ---------------- */

static void CYNoop(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; }
static id CYNil(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return nil; }
static BOOL CYYES(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return YES; }
static BOOL CYNO(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return NO; }
static double CYFar(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return kFarFuture; }
static NSString *CYFarDate(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return kFarDate; }

static void CYHookInst(Class cls, NSString *selName, IMP imp) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(selName));
    if (!m) { CY_LOG(@"miss -%@ %@", NSStringFromClass(cls), selName); return; }
    method_setImplementation(m, imp);
}

static void CYHookCls(Class cls, NSString *selName, IMP imp) {
    if (!cls) return;
    Method m = class_getClassMethod(cls, NSSelectorFromString(selName));
    if (!m) { CY_LOG(@"miss +%@ %@", NSStringFromClass(cls), selName); return; }
    method_setImplementation(m, imp);
}

/* ---------------- 会员 ---------------- */

static void CYUnlockVIP(void) {
    Class mgr = CYFindClass(@"CYUserManager");
    if (mgr) {
        CYHookCls(mgr, @"isVIP", (IMP)CYYES);
        CYHookCls(mgr, @"isSVIP", (IMP)CYYES);
    }

    Class user = CYFindClass(@"CYUser");
    if (!user) { CY_LOG(@"no CYUser"); return; }

    for (NSString *s in @[@"is_vip", @"isVip_ability", @"isSVip_ability",
                          @"isDoubleVip", @"is_vip_auto_renewal",
                          @"is_svip_auto_renewal", @"has_receive_svip",
                          @"onesvip_is_recharge_vip"]) {
        CYHookInst(user, s, (IMP)CYYES);
    }
    for (NSString *s in @[@"has_open_free_trial", @"is_under_maintenance"]) {
        CYHookInst(user, s, (IMP)CYNO);
    }
    for (NSString *s in @[@"vip_expired_at", @"svip_expired_at",
                          @"onesvip_expires_time", @"onesvip_received_time",
                          @"renew_current_time"]) {
        CYHookInst(user, s, (IMP)CYFar);
    }
    for (NSString *s in @[@"vipExpiredString", @"svipExpiredString",
                          @"format_vipExpiredString"]) {
        CYHookInst(user, s, (IMP)CYFarDate);
    }
    CYHookInst(user, @"isContainsVIPType:", (IMP)CYYES);

    CY_LOG(@"VIP unlocked");
}

/* ---------------- 推广行：高度归零 ---------------- */

/* 需要塌陷的 cell 类名 */
static BOOL CYIsPromoCell(NSString *shortName) {
    return [shortName isEqualToString:@"CYConfigActivityCell"];
}

/* 已知推广行的 "section:row" */
static NSMutableSet<NSString *> *PromoRows(void) {
    static NSMutableSet *set;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ set = [NSMutableSet set]; });
    return set;
}

static NSString *CYKey(NSInteger sec, NSInteger row) {
    return [NSString stringWithFormat:@"%ld:%ld", (long)sec, (long)row];
}

/* 触发 reload 的那张 table 直接由 cellForRow 传进来 —— 不需要遍历窗口树
   （UIApplication.windows 在 iOS 15 起 deprecated，-Werror 会直接编译失败） */
static void CYReloadTable(UITableView *tv) {
    static BOOL pending = NO;
    if (!tv || pending) return;
    pending = YES;
    __weak UITableView *weakTV = tv;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.08 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        pending = NO;
        UITableView *strong = weakTV;
        if (strong) {
            [strong reloadData];
            CY_LOG(@"reload promo table");
        }
    });
}

static void CYHookPromoRows(void) {
    Class vc = CYFindClass(@"CYConfigureViewController");
    if (!vc) { CY_LOG(@"no CYConfigureViewController"); return; }

    /* heightForRow：命中推广行返回 0 —— 这是「不留空 cell」的关键 */
    Method hm = class_getInstanceMethod(vc, @selector(tableView:heightForRowAtIndexPath:));
    if (hm) {
        double (*orig)(id, SEL, UITableView *, NSIndexPath *) =
            (double (*)(id, SEL, UITableView *, NSIndexPath *))method_getImplementation(hm);
        IMP imp = imp_implementationWithBlock(^double(id self_, UITableView *tv, NSIndexPath *ip) {
            NSString *k = CYKey(ip.section, ip.row);
            if ([PromoRows() containsObject:k]) return 0.0;
            return orig(self_, @selector(tableView:heightForRowAtIndexPath:), tv, ip);
        });
        method_setImplementation(hm, imp);
        CY_LOG(@"hook heightForRow");
    }

    /* cellForRow：识别推广 cell，记 index path，触发一次 reload */
    Method cm = class_getInstanceMethod(vc, @selector(tableView:cellForRowAtIndexPath:));
    if (cm) {
        UITableViewCell *(*orig)(id, SEL, UITableView *, NSIndexPath *) =
            (UITableViewCell *(*)(id, SEL, UITableView *, NSIndexPath *))method_getImplementation(cm);
        IMP imp = imp_implementationWithBlock(^UITableViewCell *(id self_, UITableView *tv, NSIndexPath *ip) {
            UITableViewCell *cell = orig(self_, @selector(tableView:cellForRowAtIndexPath:), tv, ip);
            if (!cell) return cell;
            if (!CYIsPromoCell(CYShortName(NSStringFromClass([cell class])))) return cell;
            /* 内容也藏掉，防止高度归零后仍绘制 */
            cell.contentView.hidden = YES;
            NSString *k = CYKey(ip.section, ip.row);
            if (![PromoRows() containsObject:k]) {
                [PromoRows() addObject:k];
                CY_LOG(@"promo row marked: %@", k);
                CYReloadTable(tv);
            }
            return cell;
        });
        method_setImplementation(cm, imp);
        CY_LOG(@"hook cellForRow");
    }
}

/* ---------------- 开屏广告 ---------------- */

static void CYSplashDidAppear(id self_, SEL _cmd, BOOL animated) {
    (void)animated; (void)_cmd;
    SEL skip = NSSelectorFromString(@"skipOut");
    if ([self_ respondsToSelector:skip]) {
        ((void (*)(id, SEL))objc_msgSend)(self_, skip);
        CY_LOG(@"splash skipOut");
    }
}

static void CYBlockSplash(void) {
    Class vc = CYFindClass(@"CYADLaunchViewController");
    if (!vc) { CY_LOG(@"no CYADLaunchViewController"); return; }

    for (NSString *s in @[@"loadADInfoWithIsHot:hotArray:",
                          @"requestADInfoWithIsHot:hotArray:",
                          @"loadADwithDict:isHot:",
                          @"showSuccessWithAD:onView:",
                          @"showFailWithAD:desc:",
                          @"preloadAD:completion:",
                          @"p_removeADViewAfterShowAD"]) {
        CYHookInst(vc, s, (IMP)CYNoop);
    }
    CYHookInst(vc, @"viewDidAppear:", (IMP)CYSplashDidAppear);
    CY_LOG(@"splash blocked");
}

/* ---------------- 广告工厂 ---------------- */

static void CYBlockAdFactory(void) {
    Class c = CYFindClass(@"CYADFactory");
    if (!c) { CY_LOG(@"no CYADFactory"); return; }
    CYHookCls(c, @"initWithType:delegate:", (IMP)CYNil);
    CYHookCls(c, @"initCaiYunWithModel:delegate:", (IMP)CYNil);
    CY_LOG(@"ad factory blocked");
}

/* ---------------- 入口 ---------------- */

static void CYInstall(void) {
    CY_LOG(@"---- install begin (v1.1.0) ----");
    Class mgr = CYFindClass(@"CYUserManager");
    Class user = CYFindClass(@"CYUser");
    Class vc0 = CYFindClass(@"CYConfigureViewController");
    Class splash = CYFindClass(@"CYADLaunchViewController");
    Class fac = CYFindClass(@"CYADFactory");
    CY_LOG(@"class probe: manager=%@ user=%@ vc=%@ splash=%@ factory=%@",
           mgr ? @"Y" : @"N", user ? @"Y" : @"N", vc0 ? @"Y" : @"N",
           splash ? @"Y" : @"N", fac ? @"Y" : @"N");

    CYUnlockVIP();
    CYHookPromoRows();
    CYBlockSplash();
    CYBlockAdFactory();
    CY_LOG(@"---- install done ----");
}

__attribute__((constructor))
static void CaiyunAdFreeInit(void) {
    @autoreleasepool {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @try { CYInstall(); }
            @catch (NSException *e) { CY_LOG(@"install failed: %@", e); }
        });
    }
}

