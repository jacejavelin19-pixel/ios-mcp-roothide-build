# Rootful: iOS 13.0+, Rootless: iOS 15.0+, Roothide: iOS 15.0+
ARCHS = arm64 arm64e
ifeq ($(THEOS_PACKAGE_SCHEME),rootless)
    TARGET := iphone:clang:latest:15.0
else ifeq ($(THEOS_PACKAGE_SCHEME),roothide)
    TARGET := iphone:clang:latest:15.0
else
    TARGET := iphone:clang:latest:13.0
endif

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = ios-mcp
BUNDLE_NAME = iosmcpprefs

ios-mcp_FILES = Tweak.x MCPServer.m MCPLogger.m HIDManager.m ScreenManager.m ClipboardManager.m AppManager.m AccessibilityManager.m TextInputManager.m FileSystemManager.m LogManager.m OCRManager.m MCPProcessUtil.m MCPAXQueryContext.m MCPAXRemoteContextResolver.m MCPUIElementSerializer.m MCPUIElementsFacade.m MCPAXAttributeBridge.m MCPAXNodeSource.m
ios-mcp_FILES += VisionOCREngine.m PaddleOCRManager.m MCPOCRRequestContext.m PlistPatchManager.m MemoryManager.m
ios-mcp_FILES += MCPMachOUtil.m EntitlementManager.m DylibInjectManager.m ClassDumpManager.m KeychainManager.m SSLKillSwitchManager.m NetworkCaptureManager.m CrashSymbolicateManager.m SQLiteQueryManager.m IL2CPPManager.m FridaManager.m MCPEngineManager.m AppStoreManager.m BinaryInspector.m PersonaManager.m ScreenStreamer.m SystemCapabilitiesManager.m
ios-mcp_FILES += src/vision/MCPGeometry.c src/server/MCPHTTPConnection.m src/server/MCPEventBus.m src/server/MCPToolRegistry.m
ios-mcp_FILES += src/vision/MCPAlertWatcher.m src/vision/MCPObserveEngine.m src/vision/MCPActionEngine.m
ios-mcp_FILES += src/appstore/MCPMZClient.m src/appstore/MCPAppStoreHybrid.m
ios-mcp_FILES += src/state/MCPNotificationWatcher.m src/state/MCPAppSnapshot.m src/ipc/MCPHelperPoolClient.m
ios-mcp_CFLAGS = -fobjc-arc -I. -Isrc -Wno-unused-function -Wno-unused-variable -Wno-deprecated-declarations -Wno-trigraphs -Wno-unknown-warning-option -Wno-cast-function-type-mismatch -Wno-unused-command-line-argument
ios-mcp_FRAMEWORKS = Foundation IOKit UIKit CoreGraphics ImageIO CoreServices QuartzCore MobileCoreServices AVFoundation Security Vision SystemConfiguration CoreBluetooth
ios-mcp_LIBRARIES = sqlite3 z

ifeq ($(THEOS_PACKAGE_SCHEME),roothide)
    ios-mcp_LIBRARIES += roothide
    ios-mcp_CFLAGS += -DMCP_ROOTHIDE=1
    iosmcpprefs_LIBRARIES = roothide
else ifeq ($(THEOS_PACKAGE_SCHEME),rootless)
    ios-mcp_CFLAGS += -DMCP_ROOTLESS=1
endif

iosmcpprefs_FILES = prefs/IOSMCPRootListController.m prefs/IOSMCPLocalization.m MCPLogger.m
iosmcpprefs_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -Wno-unused-function -Wno-unknown-warning-option -Wno-cast-function-type-mismatch
iosmcpprefs_FRAMEWORKS = UIKit CoreGraphics
iosmcpprefs_PRIVATE_FRAMEWORKS = Preferences
iosmcpprefs_LDFLAGS = -F$(THEOS)/sdks/iPhoneOS16.5.sdk/System/Library/PrivateFrameworks
iosmcpprefs_INSTALL_PATH = /Library/PreferenceBundles
iosmcpprefs_RESOURCE_DIRS = prefs/Resources

include $(THEOS_MAKE_PATH)/tweak.mk
include $(THEOS_MAKE_PATH)/bundle.mk

after-stage::
	@# Paddle runs in a separate process: SpringBoard does not link ONNX/OpenCV.
	$(ECHO_NOTHING)mkdir -p "$(THEOS_STAGING_DIR)/usr/libexec/ios-mcp" "$(THEOS_STAGING_DIR)/usr/lib/ios-mcp" "$(THEOS_STAGING_DIR)/usr/share/ios-mcp/paddleocr"$(ECHO_END)
	$(ECHO_NOTHING)cp mcp-ocr-worker/.theos/obj/mcp-ocr-worker "$(THEOS_STAGING_DIR)/usr/libexec/ios-mcp/"$(ECHO_END)
	$(ECHO_NOTHING)cp third_party/paddleocr/models/* "$(THEOS_STAGING_DIR)/usr/share/ios-mcp/paddleocr/"$(ECHO_END)
	$(ECHO_NOTHING)mkdir -p "$(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences"$(ECHO_END)
	$(ECHO_NOTHING)cp prefs/entry/ios-mcp.plist "$(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/ios-mcp.plist"$(ECHO_END)
	@# Bundle license and third-party notices for binary redistribution
	$(ECHO_NOTHING)mkdir -p "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp"$(ECHO_END)
	$(ECHO_NOTHING)cp LICENSE "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp/LICENSE"$(ECHO_END)
	$(ECHO_NOTHING)cp NOTICE "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp/NOTICE"$(ECHO_END)
	$(ECHO_NOTHING)cp THIRD_PARTY_NOTICES.md "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp/THIRD_PARTY_NOTICES.md"$(ECHO_END)
	$(ECHO_NOTHING)mkdir -p "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp/paddleocr"$(ECHO_END)
	$(ECHO_NOTHING)cp third_party/paddleocr/LICENSE* third_party/paddleocr/ONNXRuntime-ThirdPartyNotices.txt third_party/paddleocr/dependencies.lock.json "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp/paddleocr/"$(ECHO_END)
	$(ECHO_NOTHING)cp AppSync/LICENSE "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp/GPL-3.0-AppSync.txt"$(ECHO_END)
	$(ECHO_NOTHING)cp third_party/ldid/COPYING "$(THEOS_STAGING_DIR)/usr/share/doc/ios-mcp/AGPL-3.0-ldid.txt"$(ECHO_END)
	@# Bundle mcp-appsync (bypass installd signature checks)
	$(ECHO_NOTHING)mkdir -p "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries"$(ECHO_END)
	$(ECHO_NOTHING)cp AppSync/.theos/obj/mcp-appsync-installd.dylib "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries/mcp-appsync-installd.dylib"$(ECHO_END)
	$(ECHO_NOTHING)cp AppSync/AppSyncUnified-installd/mcp-appsync-installd.plist "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries/mcp-appsync-installd.plist"$(ECHO_END)
	$(ECHO_NOTHING)cp AppSync/.theos/obj/mcp-appsync-frontboard.dylib "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries/mcp-appsync-frontboard.dylib"$(ECHO_END)
	$(ECHO_NOTHING)cp AppSync/AppSyncUnified-FrontBoard/mcp-appsync-frontboard.plist "$(THEOS_STAGING_DIR)/Library/MobileSubstrate/DynamicLibraries/mcp-appsync-frontboard.plist"$(ECHO_END)
	@# Bundle mcp-appinst (CLI IPA installer)
	$(ECHO_NOTHING)mkdir -p "$(THEOS_STAGING_DIR)/usr/bin"$(ECHO_END)
	$(ECHO_NOTHING)cp AppSync/appinst/.theos/obj/mcp-appinst "$(THEOS_STAGING_DIR)/usr/bin/mcp-appinst"$(ECHO_END)
	@# Bundle mcp-roothelper (CLI TrollStore RootHelper wrapper for roothide installs)
	$(ECHO_NOTHING)cp mcp-roothelper/.theos/obj/mcp-roothelper "$(THEOS_STAGING_DIR)/usr/bin/mcp-roothelper"$(ECHO_END)
	@# Bundle mcp-ldid (CLI fakesign helper)
	$(ECHO_NOTHING)cp mcp-ldid/.theos/obj/mcp-ldid "$(THEOS_STAGING_DIR)/usr/bin/mcp-ldid"$(ECHO_END)
	@# Bundle mcp-root (setuid root helper for running commands as root from mobile)
	$(ECHO_NOTHING)cp mcp-root/.theos/obj/mcp-root "$(THEOS_STAGING_DIR)/usr/bin/mcp-root"$(ECHO_END)
	$(ECHO_NOTHING)chmod 4755 "$(THEOS_STAGING_DIR)/usr/bin/mcp-root"$(ECHO_END)
	@# Bundle mcp-logreader (unified system log reader via diagnosticd live stream)
	$(ECHO_NOTHING)cp mcp-logreader/.theos/obj/mcp-logreader "$(THEOS_STAGING_DIR)/usr/bin/mcp-logreader"$(ECHO_END)
	@# Bounded memory, keychain, and Mach-O/app modification helpers run out-of-process with scoped entitlements.
	$(ECHO_NOTHING)cp mcp-memory/.theos/obj/mcp-memory "$(THEOS_STAGING_DIR)/usr/libexec/ios-mcp/mcp-memory"$(ECHO_END)
	$(ECHO_NOTHING)cp mcp-keychain/.theos/obj/mcp-keychain "$(THEOS_STAGING_DIR)/usr/libexec/ios-mcp/mcp-keychain"$(ECHO_END)
	$(ECHO_NOTHING)cp mcp-appmod/.theos/obj/mcp-appmod "$(THEOS_STAGING_DIR)/usr/libexec/ios-mcp/mcp-appmod"$(ECHO_END)
	$(ECHO_NOTHING)cp mcp-appstore/.theos/obj/mcp-appstore "$(THEOS_STAGING_DIR)/usr/libexec/ios-mcp/mcp-appstore"$(ECHO_END)
	$(ECHO_NOTHING)cp mcp-helperd/.theos/obj/mcp-helperd "$(THEOS_STAGING_DIR)/usr/libexec/ios-mcp/mcp-helperd"$(ECHO_END)
	@# Standalone pure-Apple-SDK companion payload dylibs injected per-app (SSL Kill Switch, Network Capture, Frida Stealth).
	$(ECHO_NOTHING)cp payloads/sslkillswitch/.theos/obj/libmcp_sslks.dylib "$(THEOS_STAGING_DIR)/usr/lib/ios-mcp/libmcp_sslks.dylib"$(ECHO_END)
	$(ECHO_NOTHING)cp payloads/netcapture/.theos/obj/libmcp_netcap.dylib "$(THEOS_STAGING_DIR)/usr/lib/ios-mcp/libmcp_netcap.dylib"$(ECHO_END)
	$(ECHO_NOTHING)cp payloads/fridastealth/.theos/obj/libmcp_stealth.dylib "$(THEOS_STAGING_DIR)/usr/lib/ios-mcp/libmcp_stealth.dylib"$(ECHO_END)
	@# Custom in-process instrumentation engine (fishhook + ObjC runtime only; no RWX/JIT). Replaces the Frida Gadget.
	$(ECHO_NOTHING)cp payloads/mcpengine/.theos/obj/libmcpengine.dylib "$(THEOS_STAGING_DIR)/usr/lib/ios-mcp/libmcpengine.dylib"$(ECHO_END)

after-install::
	install.exec "killall -9 SpringBoard"
