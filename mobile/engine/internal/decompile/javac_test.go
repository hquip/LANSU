package decompile

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// javac 回环编译校验：反编译出来的 Java 必须真的能编译。
//
// 这是这套测试里唯一闭环的质量闸。其余测试验的都是「输出长得对不对」——
// 没丢基本块、非 void 方法有返回语句、两次跑结果一致、标签能解析。
// 这些加起来仍然漏掉一件事：产物作为 Java 源码是否自洽。
// 类型推断把 int 推成 boolean、三目表达式少一层括号、局部变量漏了声明、
// 强转丢了 —— 上面那些测试全是绿的，javac 一行就顶回来。
//
// 语料是显式白名单而不是「扫全部样本」：真实 APK 里绝大多数类引用 android.jar，
// 而 android.jar 不该成为跑 go test 的前置条件。白名单里的 477 个类零 classpath
// 就能编译 —— 算法类（RC4、Lzss、快排、埃氏筛）验控制流和表达式，
// 接口与 R / BuildConfig 类验类头、修饰符和静态字段初值，两头互补。
// 加了新样本想扩充白名单，跑下面的 TestJavacScan 让它把结果打印出来。

// javacCorpus 是必须能编译通过的类，按样本分组，用 Java 名。
// 内部类写成 Outer$Inner —— 那就是 ascgo 给它起的类名，见 SourcePath。
// 键是 loadDexFiles 的键：裸 DEX 是文件名，APK 里的是「文件名/条目名」。
var javacCorpus = map[string][]string{
	"AnalysisTest.dex": {
		"AnalysisTest",
	},
	"Annotation_classes.dex": {
		"android.arch.core.internal.SafeIterableMap$1",
		"android.arch.lifecycle.BuildConfig",
		"android.arch.lifecycle.LifecycleObserver",
		"android.arch.lifecycle.R",
		"android.arch.lifecycle.ReportFragment$ActivityInitializationListener",
		"android.support.annotation.AnimRes",
		"android.support.annotation.AnimatorRes",
		"android.support.annotation.AnyRes",
		"android.support.annotation.AnyThread",
		"android.support.annotation.ArrayRes",
		"android.support.annotation.AttrRes",
		"android.support.annotation.BinderThread",
		"android.support.annotation.BoolRes",
		"android.support.annotation.CallSuper",
		"android.support.annotation.CheckResult",
		"android.support.annotation.ColorInt",
		"android.support.annotation.ColorLong",
		"android.support.annotation.ColorRes",
		"android.support.annotation.DimenRes",
		"android.support.annotation.Dimension",
		"android.support.annotation.DrawableRes",
		"android.support.annotation.FloatRange",
		"android.support.annotation.FontRes",
		"android.support.annotation.FractionRes",
		"android.support.annotation.GuardedBy",
		"android.support.annotation.HalfFloat",
		"android.support.annotation.IdRes",
		"android.support.annotation.IntDef",
		"android.support.annotation.IntRange",
		"android.support.annotation.IntegerRes",
		"android.support.annotation.InterpolatorRes",
		"android.support.annotation.Keep",
		"android.support.annotation.LayoutRes",
		"android.support.annotation.MainThread",
		"android.support.annotation.MenuRes",
		"android.support.annotation.NavigationRes",
		"android.support.annotation.NonNull",
		"android.support.annotation.Nullable",
		"android.support.annotation.PluralsRes",
		"android.support.annotation.Px",
		"android.support.annotation.RawRes",
		"android.support.annotation.RequiresApi",
		"android.support.annotation.RequiresPermission",
		"android.support.annotation.RequiresPermission$Read",
		"android.support.annotation.RequiresPermission$Write",
		"android.support.annotation.Size",
		"android.support.annotation.StringDef",
		"android.support.annotation.StringRes",
		"android.support.annotation.StyleRes",
		"android.support.annotation.StyleableRes",
		"android.support.annotation.TransitionRes",
		"android.support.annotation.UiThread",
		"android.support.annotation.VisibleForTesting",
		"android.support.annotation.WorkerThread",
		"android.support.annotation.XmlRes",
		"android.support.compat.BuildConfig",
		"android.support.compat.R",
		"android.support.compat.R$attr",
		"android.support.compat.R$bool",
		"android.support.compat.R$color",
		"android.support.compat.R$dimen",
		"android.support.compat.R$drawable",
		"android.support.compat.R$id",
		"android.support.compat.R$integer",
		"android.support.compat.R$layout",
		"android.support.compat.R$string",
		"android.support.compat.R$style",
		"android.support.constraint.BuildConfig",
		"android.support.constraint.ConstraintSet$1",
		"android.support.constraint.R",
		"android.support.constraint.R$attr",
		"android.support.constraint.R$id",
		"android.support.constraint.solver.Pools$Pool",
		"android.support.coreui.BuildConfig",
		"android.support.coreui.R",
		"android.support.coreui.R$attr",
		"android.support.coreui.R$bool",
		"android.support.coreui.R$color",
		"android.support.coreui.R$dimen",
		"android.support.coreui.R$drawable",
		"android.support.coreui.R$id",
		"android.support.coreui.R$integer",
		"android.support.coreui.R$layout",
		"android.support.coreui.R$string",
		"android.support.coreui.R$style",
		"android.support.coreutils.BuildConfig",
		"android.support.coreutils.R",
		"android.support.coreutils.R$attr",
		"android.support.coreutils.R$bool",
		"android.support.coreutils.R$color",
		"android.support.coreutils.R$dimen",
		"android.support.coreutils.R$drawable",
		"android.support.coreutils.R$id",
		"android.support.coreutils.R$integer",
		"android.support.coreutils.R$layout",
		"android.support.coreutils.R$string",
		"android.support.coreutils.R$style",
		"android.support.fragment.BuildConfig",
		"android.support.fragment.R",
		"android.support.fragment.R$attr",
		"android.support.fragment.R$bool",
		"android.support.fragment.R$color",
		"android.support.fragment.R$dimen",
		"android.support.fragment.R$drawable",
		"android.support.fragment.R$id",
		"android.support.fragment.R$integer",
		"android.support.fragment.R$layout",
		"android.support.fragment.R$string",
		"android.support.fragment.R$style",
		"android.support.graphics.drawable.AnimatorInflaterCompat$1",
		"android.support.graphics.drawable.BuildConfig",
		"android.support.graphics.drawable.R",
		"android.support.graphics.drawable.R$attr",
		"android.support.graphics.drawable.R$bool",
		"android.support.graphics.drawable.R$color",
		"android.support.graphics.drawable.R$dimen",
		"android.support.graphics.drawable.R$drawable",
		"android.support.graphics.drawable.R$id",
		"android.support.graphics.drawable.R$integer",
		"android.support.graphics.drawable.R$layout",
		"android.support.graphics.drawable.R$string",
		"android.support.graphics.drawable.R$style",
		"android.support.graphics.drawable.animated.BuildConfig",
		"android.support.graphics.drawable.animated.R",
		"android.support.graphics.drawable.animated.R$attr",
		"android.support.graphics.drawable.animated.R$bool",
		"android.support.graphics.drawable.animated.R$color",
		"android.support.graphics.drawable.animated.R$dimen",
		"android.support.graphics.drawable.animated.R$drawable",
		"android.support.graphics.drawable.animated.R$id",
		"android.support.graphics.drawable.animated.R$integer",
		"android.support.graphics.drawable.animated.R$layout",
		"android.support.graphics.drawable.animated.R$string",
		"android.support.graphics.drawable.animated.R$style",
		"android.support.v4.app.ActivityCompat$OnRequestPermissionsResultCallback",
		"android.support.v4.app.Fragment$InstantiationException",
		"android.support.v4.app.Fragment$OnStartEnterTransitionListener",
		"android.support.v4.app.FragmentManager$BackStackEntry",
		"android.support.v4.app.FragmentManager$OnBackStackChangedListener",
		"android.support.v4.app.FrameMetricsAggregator$1",
		"android.support.v4.app.NotificationCompat$NotificationVisibility",
		"android.support.v4.app.NotificationCompatExtras",
		"android.support.v4.app.RemoteInputCompatBase",
		"android.support.v4.app.SharedElementCallback$OnSharedElementsReadyListener",
		"android.support.v4.content.ModernAsyncTask$1",
		"android.support.v4.content.ModernAsyncTask$WorkerRunnable",
		"android.support.v4.content.SharedPreferencesCompat",
		"android.support.v4.content.pm.ActivityInfoCompat",
		"android.support.v4.content.pm.ShortcutInfoCompat$1",
		"android.support.v4.content.res.FontResourcesParserCompat$FamilyResourceEntry",
		"android.support.v4.content.res.FontResourcesParserCompat$FetchStrategy",
		"android.support.v4.content.res.FontResourcesParserCompat$FontFamilyFilesResourceEntry",
		"android.support.v4.content.res.FontResourcesParserCompat$FontFileResourceEntry",
		"android.support.v4.graphics.PathParser$ExtractFloatResult",
		"android.support.v4.graphics.TypefaceCompatBaseImpl$StyleExtractor",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompat$AuthenticationCallback",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompat$AuthenticationResult",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompat$CryptoObject",
		"android.support.v4.math.MathUtils",
		"android.support.v4.net.DatagramSocketWrapper",
		"android.support.v4.net.DatagramSocketWrapper$DatagramSocketImplWrapper",
		"android.support.v4.os.CancellationSignal$OnCancelListener",
		"android.support.v4.os.OperationCanceledException",
		"android.support.v4.print.PrintHelper$1",
		"android.support.v4.print.PrintHelper$ColorMode",
		"android.support.v4.print.PrintHelper$OnPrintFinishCallback",
		"android.support.v4.print.PrintHelper$Orientation",
		"android.support.v4.print.PrintHelper$ScaleMode",
		"android.support.v4.provider.FontsContractCompat$5",
		"android.support.v4.provider.SelfDestructiveThread$ReplyCallback",
		"android.support.v4.text.BidiFormatter$1",
		"android.support.v4.text.TextDirectionHeuristicCompat",
		"android.support.v4.text.TextDirectionHeuristicsCompat$TextDirectionAlgorithm",
		"android.support.v4.text.TextDirectionHeuristicsCompat$TextDirectionHeuristicImpl",
		"android.support.v4.text.TextDirectionHeuristicsCompat$TextDirectionHeuristicInternal",
		"android.support.v4.util.CircularArray",
		"android.support.v4.util.CircularIntArray",
		"android.support.v4.util.ContainerHelpers",
		"android.support.v4.util.LongSparseArray",
		"android.support.v4.util.Pair",
		"android.support.v4.util.Pools",
		"android.support.v4.util.Pools$Pool",
		"android.support.v4.util.SparseArrayCompat",
		"android.support.v4.view.ActionProvider$VisibilityListener",
		"android.support.v4.view.NestedScrollingChild",
		"android.support.v4.view.NestedScrollingChild2",
		"android.support.v4.view.ScrollingView",
		"android.support.v4.view.ViewCompat$AccessibilityLiveRegion",
		"android.support.v4.view.ViewCompat$ImportantForAccessibility",
		"android.support.v4.view.ViewCompat$LayerType",
		"android.support.v4.view.ViewCompat$LayoutDirectionMode",
		"android.support.v4.view.ViewCompat$OverScroll",
		"android.support.v4.view.ViewCompat$ResolvedLayoutDirectionMode",
		"android.support.v4.view.ViewPager$1",
		"android.support.v4.view.ViewPager$DecorView",
		"android.support.v4.view.ViewPager$ItemInfo",
		"android.support.v4.view.ViewPager$OnPageChangeListener",
		"android.support.v4.view.ViewPager$SimpleOnPageChangeListener",
		"android.support.v4.view.WindowCompat",
		"android.support.v4.view.accessibility.AccessibilityManagerCompat$AccessibilityStateChangeListener",
		"android.support.v4.view.accessibility.AccessibilityManagerCompat$AccessibilityStateChangeListenerCompat",
		"android.support.v4.view.accessibility.AccessibilityManagerCompat$TouchExplorationStateChangeListener",
		"android.support.v4.widget.DrawerLayout$EdgeGravity",
		"android.support.v4.widget.DrawerLayout$LockMode",
		"android.support.v4.widget.DrawerLayout$State",
		"android.support.v4.widget.FocusStrategy$CollectionAdapter",
		"android.support.v4.widget.SwipeRefreshLayout$OnRefreshListener",
		"android.support.v7.app.ActionBar$OnMenuVisibilityListener",
		"android.support.v7.app.ActionBar$OnNavigationListener",
		"android.support.v7.app.AppCompatDelegate$ApplyableNightMode",
		"android.support.v7.app.TwilightCalculator",
		"android.support.v7.app.TwilightManager$TwilightState",
		"android.support.v7.appcompat.BuildConfig",
		"android.support.v7.appcompat.R",
		"android.support.v7.appcompat.R$anim",
		"android.support.v7.appcompat.R$attr",
		"android.support.v7.appcompat.R$bool",
		"android.support.v7.appcompat.R$color",
		"android.support.v7.appcompat.R$dimen",
		"android.support.v7.appcompat.R$drawable",
		"android.support.v7.appcompat.R$id",
		"android.support.v7.appcompat.R$integer",
		"android.support.v7.appcompat.R$layout",
		"android.support.v7.appcompat.R$string",
		"android.support.v7.appcompat.R$style",
		"android.support.v7.content.res.GrowingArrayUtils",
		"android.support.v7.view.CollapsibleActionView",
		"android.support.v7.view.menu.BaseWrapper",
		"android.support.v7.view.menu.CascadingMenuPopup$HorizPosition",
		"android.support.v7.widget.ActionBarOverlayLayout$ActionBarVisibilityCallback",
		"android.support.v7.widget.ContentFrameLayout$OnAttachListener",
		"android.support.v7.widget.RtlSpacingHelper",
		"android.support.v7.widget.SearchView$OnCloseListener",
		"android.support.v7.widget.SearchView$OnQueryTextListener",
		"android.support.v7.widget.SearchView$OnSuggestionListener",
		"android.support.v7.widget.TooltipCompat$1",
		"com.android.example.text.styling.R",
		"com.android.example.text.styling.R$anim",
		"com.android.example.text.styling.R$array",
		"com.android.example.text.styling.R$attr",
		"com.android.example.text.styling.R$bool",
		"com.android.example.text.styling.R$color",
		"com.android.example.text.styling.R$dimen",
		"com.android.example.text.styling.R$drawable",
		"com.android.example.text.styling.R$font",
		"com.android.example.text.styling.R$id",
		"com.android.example.text.styling.R$integer",
		"com.android.example.text.styling.R$layout",
		"com.android.example.text.styling.R$mipmap",
		"com.android.example.text.styling.R$string",
		"com.android.example.text.styling.R$style",
	},
	// ExceptionHandling 这三个是 throws 的回归哨兵：漏读 dalvik.annotation.Throws
	// 就是 unreported exception，一编译就露。重新扫白名单时别把这条注释扫没了。
	"ExceptionHandling.dex": {
		"AnotherException",
		"ExceptionHandling",
		"SomeException",
	},
	"FieldsTest.dex": {
		"FieldsTest",
	},
	"FillArrays.dex": {
		"FillArrays",
	},
	"InterfaceCls.dex": {
		"InterfaceCls",
	},
	"StringTests.dex": {
		"StringTests",
	},
	"Test.dex": {
		"Test",
	},
	"TestActivity.apk/classes.dex": {
		"TestDefaultPackage",
		"TestDefaultPackage$TestInnerClass",
		"TestDefaultPackage$TestInnerClass$TestInnerInnerClass",
		"android.annotation.SuppressLint",
		"android.annotation.TargetApi",
		"android.support.v4.app.Fragment$InstantiationException",
		"android.support.v4.app.FragmentManager$BackStackEntry",
		"android.support.v4.app.FragmentManager$OnBackStackChangedListener",
		"android.support.v4.app.FragmentTabHost$1",
		"android.support.v4.app.ServiceCompat",
		"android.support.v4.content.ModernAsyncTask$1",
		"android.support.v4.content.ModernAsyncTask$WorkerRunnable",
		"android.support.v4.content.pm.ActivityInfoCompat",
		"android.support.v4.net.TrafficStatsCompat$1",
		"android.support.v4.net.TrafficStatsCompat$BaseTrafficStatsCompatImpl",
		"android.support.v4.net.TrafficStatsCompat$BaseTrafficStatsCompatImpl$1",
		"android.support.v4.net.TrafficStatsCompat$BaseTrafficStatsCompatImpl$SocketTags",
		"android.support.v4.net.TrafficStatsCompat$TrafficStatsCompatImpl",
		"android.support.v4.util.DebugUtils",
		"android.support.v4.util.LongSparseArray",
		"android.support.v4.util.SparseArrayCompat",
		"android.support.v4.util.TimeUtils",
		"android.support.v4.view.KeyEventCompat$KeyEventVersionImpl",
		"android.support.v4.view.PagerTitleStrip$1",
		"android.support.v4.view.ViewPager$1",
		"android.support.v4.view.ViewPager$Decor",
		"android.support.v4.view.ViewPager$ItemInfo",
		"android.support.v4.view.ViewPager$OnPageChangeListener",
		"android.support.v4.view.ViewPager$SimpleOnPageChangeListener",
		"android.support.v4.view.accessibility.AccessibilityManagerCompatIcs$AccessibilityStateChangeListenerBridge",
		"android.support.v4.widget.CursorAdapter$1",
		"android.support.v4.widget.SearchViewCompatHoneycomb$OnQueryTextListenerCompatBridge",
		"tests.androguard.BuildConfig",
		"tests.androguard.Eratosthene",
		"tests.androguard.Lzss",
		"tests.androguard.R",
		"tests.androguard.R$attr",
		"tests.androguard.R$drawable",
		"tests.androguard.R$layout",
		"tests.androguard.R$string",
		"tests.androguard.RC4",
		"tests.androguard.TestArr$ays",
		"tests.androguard.TestArr$ays$InternField",
		"tests.androguard.TestExceptions",
		"tests.androguard.TestIfs",
		"tests.androguard.TestInvoke",
		"tests.androguard.TestLoops$Loop",
		"tests.androguard.TestQuickSort",
		"tests.androguard.TestQuickSort2",
		"tests.androguard.TestSynthetic",
		"tests.androguard.TestSynthetic$1",
		"tests.androguard.TestSynthetic$2",
		"tests.androguard.TestSynthetic$3",
		"tests.androguard.TestSynthetic$4",
		"tests.androguard.TestSynthetic$Bridge",
		"tests.androguard.TestSynthetic$BridgeExt",
	},
	"a2dp.Vol_137.apk/classes.dex": {
		"a2dp.Vol.BuildConfig",
		"a2dp.Vol.FileNameCleaner",
		"a2dp.Vol.R",
		"a2dp.Vol.R$array",
		"a2dp.Vol.R$attr",
		"a2dp.Vol.R$dimen",
		"a2dp.Vol.R$drawable",
		"a2dp.Vol.R$id",
		"a2dp.Vol.R$layout",
		"a2dp.Vol.R$menu",
		"a2dp.Vol.R$mipmap",
		"a2dp.Vol.R$string",
		"a2dp.Vol.R$xml",
		"android.support.annotation.AnimRes",
		"android.support.annotation.AnimatorRes",
		"android.support.annotation.AnyRes",
		"android.support.annotation.AnyThread",
		"android.support.annotation.ArrayRes",
		"android.support.annotation.AttrRes",
		"android.support.annotation.BinderThread",
		"android.support.annotation.BoolRes",
		"android.support.annotation.CallSuper",
		"android.support.annotation.CheckResult",
		"android.support.annotation.ColorInt",
		"android.support.annotation.ColorRes",
		"android.support.annotation.DimenRes",
		"android.support.annotation.Dimension",
		"android.support.annotation.DrawableRes",
		"android.support.annotation.FloatRange",
		"android.support.annotation.FractionRes",
		"android.support.annotation.IdRes",
		"android.support.annotation.IntDef",
		"android.support.annotation.IntRange",
		"android.support.annotation.IntegerRes",
		"android.support.annotation.InterpolatorRes",
		"android.support.annotation.Keep",
		"android.support.annotation.LayoutRes",
		"android.support.annotation.MainThread",
		"android.support.annotation.MenuRes",
		"android.support.annotation.NonNull",
		"android.support.annotation.Nullable",
		"android.support.annotation.PluralsRes",
		"android.support.annotation.Px",
		"android.support.annotation.RawRes",
		"android.support.annotation.RequiresApi",
		"android.support.annotation.RequiresPermission",
		"android.support.annotation.RequiresPermission$Read",
		"android.support.annotation.RequiresPermission$Write",
		"android.support.annotation.Size",
		"android.support.annotation.StringDef",
		"android.support.annotation.StringRes",
		"android.support.annotation.StyleRes",
		"android.support.annotation.StyleableRes",
		"android.support.annotation.TransitionRes",
		"android.support.annotation.UiThread",
		"android.support.annotation.VisibleForTesting",
		"android.support.annotation.WorkerThread",
		"android.support.annotation.XmlRes",
		"android.support.compat.BuildConfig",
		"android.support.compat.R",
		"android.support.coreui.BuildConfig",
		"android.support.coreui.R",
		"android.support.coreutils.BuildConfig",
		"android.support.coreutils.R",
		"android.support.fragment.BuildConfig",
		"android.support.fragment.R",
		"android.support.mediacompat.BuildConfig",
		"android.support.mediacompat.R",
		"android.support.v4.BuildConfig",
		"android.support.v4.R",
		"android.support.v4.app.ActivityCompat$OnRequestPermissionsResultCallback",
		"android.support.v4.app.ActivityCompatApi23$OnSharedElementsReadyListenerBridge",
		"android.support.v4.app.ActivityCompatApi23$RequestPermissionsRequestCodeValidator",
		"android.support.v4.app.Fragment$InstantiationException",
		"android.support.v4.app.FragmentManager$BackStackEntry",
		"android.support.v4.app.FragmentManager$OnBackStackChangedListener",
		"android.support.v4.app.NotificationCompatApi23",
		"android.support.v4.app.NotificationCompatExtras",
		"android.support.v4.app.NotificationCompatIceCreamSandwich",
		"android.support.v4.app.NotificationManagerCompatIceCreamSandwich",
		"android.support.v4.app.RemoteInputCompatBase",
		"android.support.v4.app.SharedElementCallback$OnSharedElementsReadyListener",
		"android.support.v4.content.ModernAsyncTask$1",
		"android.support.v4.content.ModernAsyncTask$WorkerRunnable",
		"android.support.v4.content.PermissionChecker$PermissionResult",
		"android.support.v4.content.SharedPreferencesCompat",
		"android.support.v4.content.pm.ActivityInfoCompat",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompat$AuthenticationCallback",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompat$AuthenticationResult",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompat$CryptoObject",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompatApi23$AuthenticationCallback",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompatApi23$AuthenticationResultInternal",
		"android.support.v4.hardware.fingerprint.FingerprintManagerCompatApi23$CryptoObject",
		"android.support.v4.media.MediaBrowserCompat$ConnectionCallback$ConnectionCallbackInternal",
		"android.support.v4.media.MediaBrowserCompatApi21$ConnectionCallback",
		"android.support.v4.media.MediaBrowserCompatApi21$SubscriptionCallback",
		"android.support.v4.media.MediaBrowserProtocol",
		"android.support.v4.media.MediaBrowserServiceCompat$Result",
		"android.support.v4.media.TransportController",
		"android.support.v4.media.TransportStateListener",
		"android.support.v4.media.VolumeProviderCompatApi21$Delegate",
		"android.support.v4.media.session.MediaControllerCompat$PlaybackInfo",
		"android.support.v4.media.session.MediaControllerCompatApi23",
		"android.support.v4.media.session.MediaControllerCompatApi24",
		"android.support.v4.media.session.MediaSessionCompat$OnActiveChangeListener",
		"android.support.v4.media.session.MediaSessionCompatApi18$Callback",
		"android.support.v4.media.session.MediaSessionCompatApi19$Callback",
		"android.support.v4.net.DatagramSocketWrapper",
		"android.support.v4.net.DatagramSocketWrapper$DatagramSocketImplWrapper",
		"android.support.v4.net.TrafficStatsCompat$BaseTrafficStatsCompatImpl",
		"android.support.v4.net.TrafficStatsCompat$BaseTrafficStatsCompatImpl$1",
		"android.support.v4.net.TrafficStatsCompat$BaseTrafficStatsCompatImpl$SocketTags",
		"android.support.v4.net.TrafficStatsCompat$TrafficStatsCompatImpl",
		"android.support.v4.os.CancellationSignal$OnCancelListener",
		"android.support.v4.os.OperationCanceledException",
		"android.support.v4.print.PrintHelper$1",
		"android.support.v4.print.PrintHelper$OnPrintFinishCallback",
		"android.support.v4.print.PrintHelperKitkat$OnPrintFinishCallback",
		"android.support.v4.text.BidiFormatter$1",
		"android.support.v4.text.ICUCompat$ICUCompatImpl",
		"android.support.v4.text.ICUCompat$ICUCompatImplBase",
		"android.support.v4.text.TextDirectionHeuristicCompat",
		"android.support.v4.text.TextDirectionHeuristicsCompat$TextDirectionAlgorithm",
		"android.support.v4.text.TextDirectionHeuristicsCompat$TextDirectionHeuristicImpl",
		"android.support.v4.text.TextDirectionHeuristicsCompat$TextDirectionHeuristicInternal",
		"android.support.v4.text.util.LinkifyCompat$LinkifyMask",
		"android.support.v4.util.CircularArray",
		"android.support.v4.util.CircularIntArray",
		"android.support.v4.util.ContainerHelpers",
		"android.support.v4.util.LongSparseArray",
		"android.support.v4.util.Pair",
		"android.support.v4.util.Pools",
		"android.support.v4.util.Pools$Pool",
		"android.support.v4.util.SparseArrayCompat",
		"android.support.v4.view.ActionProvider$VisibilityListener",
		"android.support.v4.view.NestedScrollingChild",
		"android.support.v4.view.ScaleGestureDetectorCompat$BaseScaleGestureDetectorImpl",
		"android.support.v4.view.ScaleGestureDetectorCompat$ScaleGestureDetectorImpl",
		"android.support.v4.view.ScrollingView",
		"android.support.v4.view.ViewCompat$ScrollIndicators",
		"android.support.v4.view.ViewPager$1",
		"android.support.v4.view.ViewPager$DecorView",
		"android.support.v4.view.ViewPager$ItemInfo",
		"android.support.v4.view.ViewPager$OnPageChangeListener",
		"android.support.v4.view.ViewPager$SimpleOnPageChangeListener",
		"android.support.v4.view.WindowCompat",
		"android.support.v4.view.accessibility.AccessibilityManagerCompat$AccessibilityStateChangeListener",
		"android.support.v4.view.accessibility.AccessibilityManagerCompat$AccessibilityStateChangeListenerCompat",
		"android.support.v4.view.accessibility.AccessibilityManagerCompat$TouchExplorationStateChangeListener",
		"android.support.v4.view.accessibility.AccessibilityManagerCompatIcs$AccessibilityStateChangeListenerBridge",
		"android.support.v4.view.accessibility.AccessibilityManagerCompatKitKat$TouchExplorationStateChangeListenerBridge",
		"android.support.v4.widget.DrawerLayoutImpl",
		"android.support.v4.widget.FocusStrategy$CollectionAdapter",
		"android.support.v4.widget.MaterialProgressDrawable$ProgressDrawableSize",
		"android.support.v4.widget.SearchViewCompat$OnCloseListener",
		"android.support.v4.widget.SearchViewCompat$OnCloseListenerCompat",
		"android.support.v4.widget.SearchViewCompat$OnQueryTextListener",
		"android.support.v4.widget.SearchViewCompat$OnQueryTextListenerCompat",
		"android.support.v4.widget.SearchViewCompatHoneycomb$OnCloseListenerCompatBridge",
		"android.support.v4.widget.SearchViewCompatHoneycomb$OnQueryTextListenerCompatBridge",
		"android.support.v4.widget.SwipeRefreshLayout$OnRefreshListener",
	},
}

// 每个样本单独建目录、单独编译，不是把 134 个类堆在一起。
// 三个样本里都有 android.support.v4.util.DebugUtils，SourcePath 算出来是同一个
// 相对路径 —— 堆在一起写盘后写的直接覆盖先写的，134 次 WriteFile 只落地 101 个
// 文件，而 javac 照样退出码 0。分样本之后同名类也不会互相顶替实现。
func TestJavacRoundTrip(t *testing.T) {
	javac := findJavac(t)
	files := loadDexFiles(t)

	names := make([]string, 0, len(javacCorpus))
	for n := range javacCorpus {
		names = append(names, n)
	}
	sort.Strings(names)

	total := 0
	for _, name := range names {
		f := files[name]
		if f == nil {
			have := make([]string, 0, len(files))
			for k := range files {
				have = append(have, k)
			}
			sort.Strings(have)
			t.Fatalf("白名单引用了 %s，但 testdata 里没有这个样本。现有的是：\n  %s",
				name, strings.Join(have, "\n  "))
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			outDir := filepath.Join(dir, "out")
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				t.Fatal(err)
			}
			srcs := writeCorpus(t, filepath.Join(dir, "src"), f, javacCorpus[name])

			out, err := runJavac(javac, outDir, dir, srcs)
			if err != nil {
				t.Errorf("javac 编译反编译产物失败（%v）：\n%s", err, out)
				// 把出错的源码贴出来，否则只有「第 37 行 error」根本没法查
				for p := range errorFiles(out) {
					if b, e := os.ReadFile(p); e == nil {
						t.Logf("---- %s ----\n%s", filepath.Base(p), numbered(string(b)))
					}
				}
				return
			}

			// javac 退出码 0 不等于干了活：源文件列表为空、或者源码被覆盖少了，
			// 它一样返回 0。数 .class 才是「确实编译了这么多类」的证据。
			n := 0
			filepath.WalkDir(outDir, func(_ string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".class") {
					n++
				}
				return nil
			})
			if n < len(srcs) {
				t.Errorf("javac 成功返回但只产出 %d 个 .class，源文件有 %d 个", n, len(srcs))
			}
			total += len(srcs)
		})
	}
	t.Logf("%d 个样本共 %d 个类，反编译后经 javac 编译通过", len(names), total)
}

// TestJavacScan 不是质量闸，是维护白名单用的发现工具。
//
// 把所有样本的所有类反编译出来，用「编译 → 剔除报错文件 → 再编译」迭代求出
// 最大可编译子集，按 javacCorpus 的格式打印。默认跳过：跑一遍要几分钟，而且
// 大多数类会因为缺 android.jar 被剔除 —— 那是缺依赖，不是反编译缺陷。
//
//	ASCGO_JAVAC_SCAN=1 go test ./internal/decompile -run TestJavacScan -v -timeout 30m
func TestJavacScan(t *testing.T) {
	if os.Getenv("ASCGO_JAVAC_SCAN") == "" {
		t.Skip("设 ASCGO_JAVAC_SCAN=1 才跑（这是白名单发现工具，不是质量闸）")
	}
	javac := findJavac(t)
	files := loadDexFiles(t)

	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	result := map[string][]string{}
	for _, name := range names {
		dc := New(files[name], DefaultOptions())
		all := dc.ClassNames()

		dir := t.TempDir()
		srcDir := filepath.Join(dir, "src")
		byPath := map[string]string{} // 源文件路径 -> Java 类名
		var srcs []string
		for _, desc := range all {
			src, err := dc.DecompileClassDesc(desc)
			if err != nil {
				continue
			}
			p := filepath.Join(srcDir, SourcePath(desc))
			if os.MkdirAll(filepath.Dir(p), 0o755) != nil {
				continue
			}
			if os.WriteFile(p, []byte(src), 0o644) != nil {
				continue
			}
			byPath[argPath(p)] = DescToJava(desc)
			srcs = append(srcs, p)
		}

		good := maxCompilable(t, javac, dir, srcs)
		t.Logf("%-42s %d/%d 个类可独立编译", name, len(good), len(srcs))
		for _, p := range good {
			result[name] = append(result[name], byPath[argPath(p)])
		}
		sort.Strings(result[name])
	}

	var b strings.Builder
	b.WriteString("var javacCorpus = map[string][]string{\n")
	for _, name := range names {
		if len(result[name]) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\t%q: {\n", name)
		for _, c := range result[name] {
			fmt.Fprintf(&b, "\t\t%q,\n", c)
		}
		b.WriteString("\t},\n")
	}
	b.WriteString("}\n")
	t.Logf("可直接贴进 javac_test.go 的白名单：\n%s", b.String())
}

// ---------- helpers ----------

func findJavac(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("javac"); err == nil {
		return p
	}
	if jh := os.Getenv("JAVA_HOME"); jh != "" {
		p := filepath.Join(jh, "bin", "javac")
		if runtime.GOOS == "windows" {
			p += ".exe"
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("PATH 和 JAVA_HOME 里都没有 javac，跳过回环编译校验")
	return ""
}

// writeCorpus 把一个样本里白名单指定的类反编译落盘，返回 .java 路径。
//
// 目录按包名展开（SourcePath）而不是平铺：public 类要求文件名与类名一致，
// 包结构对了 javac 才能在同一批里互相解析引用。
func writeCorpus(t *testing.T, srcDir string, f *dex.File, want []string) []string {
	t.Helper()
	dc := New(f, DefaultOptions())
	index := map[string]string{} // Java 名 -> 描述符
	for _, desc := range dc.ClassNames() {
		index[DescToJava(desc)] = desc
	}

	out := make([]string, 0, len(want))
	seen := map[string]string{} // 相对路径 -> 已占用它的 Java 名
	for _, java := range want {
		desc, ok := index[java]
		if !ok {
			t.Fatalf("样本里没有类 %s", java)
		}
		rel := SourcePath(desc)
		// 同一样本内也可能撞车：Lcom/A$B; 和 Lcom/A/B; 都落到 com/A/B.java。
		// 静默覆盖会让白名单看着有 N 项、实际只编译了 N-1 项，必须显式拦住。
		if prev, dup := seen[strings.ToLower(rel)]; dup {
			t.Fatalf("%s 和 %s 的源码路径都是 %s，白名单里只能留一个", prev, java, rel)
		}
		seen[strings.ToLower(rel)] = java

		src, err := dc.DecompileClassDesc(desc)
		if err != nil {
			t.Fatalf("反编译 %s 失败: %v", java, err)
		}
		p := filepath.Join(srcDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

// runJavac 编译一批源文件。
//
// 三个参数都不是可有可无的：
//   - -encoding UTF-8：产物的注释是中文，中文 Windows 上 javac 默认按 GBK 读，
//     会报 unmappable character 然后以退出码 1 失败 —— 和反编译质量无关的假红。
//   - -J-Duser.language=en：让诊断信息是英文，否则 GBK 终端里是乱码，也没法解析文件名。
//   - -proc:none：不跑注解处理器，产物里的注解都是占位的。
//
// 源文件列表走 @argfile 而不是直接拼命令行：Windows 的 CreateProcess 命令行上限
// 32767 字符，扫描 1280 个类时路径加起来早就超了。
func runJavac(javac, outDir, workDir string, srcs []string) (string, error) {
	var lines []string
	for _, s := range srcs {
		lines = append(lines, `"`+argPath(s)+`"`)
	}
	af := filepath.Join(workDir, "javac.args")
	if err := os.WriteFile(af, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		return "", err
	}
	cmd := exec.Command(javac,
		"-J-Duser.language=en",
		"-encoding", "UTF-8",
		"-nowarn", "-proc:none",
		"-Xmaxerrs", "100000",
		"-d", outDir,
		"@"+af,
	)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

// argPath 归一化成 javac @argfile 能吃的形式。
// argfile 里反斜杠会被当转义符，Windows 路径必须转成正斜杠 —— javac 两种都认。
func argPath(p string) string { return filepath.ToSlash(p) }

var javacErrRe = regexp.MustCompile(`(?m)^(.+?\.java):\d+: error:`)

// errorFiles 从 javac 输出里挑出报错的源文件，键是 argPath 形式。
func errorFiles(out string) map[string]bool {
	bad := map[string]bool{}
	for _, m := range javacErrRe.FindAllStringSubmatch(out, -1) {
		bad[argPath(m[1])] = true
	}
	return bad
}

// maxCompilable 求最大可编译子集：编译 → 剔除报错文件 → 再编译，直到全过。
//
// 迭代而不是一轮定胜负，是因为类之间有依赖：B 编译不过被剔除后，引用 B 的 A
// 下一轮才会暴露成 cannot find symbol。一轮剔不掉任何文件就说明剩下的错误
// 定位不到具体文件（比如 javac 自身的 error: cannot access），停下来别空转。
func maxCompilable(t *testing.T, javac, dir string, srcs []string) []string {
	t.Helper()
	cur := append([]string(nil), srcs...)
	for round := 1; len(cur) > 0; round++ {
		outDir := filepath.Join(dir, fmt.Sprintf("out%d", round))
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatal(err)
		}
		out, err := runJavac(javac, outDir, dir, cur)
		if err == nil {
			return cur
		}
		bad := errorFiles(out)
		next := make([]string, 0, len(cur))
		for _, p := range cur {
			if !bad[argPath(p)] {
				next = append(next, p)
			}
		}
		if len(next) == len(cur) {
			t.Logf("第 %d 轮失败但没能定位到出错文件，停止：\n%s", round, head(out, 20))
			return nil
		}
		cur = next
	}
	return nil
}

func head(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = append(lines[:n], fmt.Sprintf("…（还有 %d 行）", len(lines)-n))
	}
	return strings.Join(lines, "\n")
}

// numbered 给源码加行号，好对上 javac 报的行。
func numbered(s string) string {
	var b strings.Builder
	for i, l := range strings.Split(s, "\n") {
		fmt.Fprintf(&b, "%4d | %s\n", i+1, l)
	}
	return b.String()
}
