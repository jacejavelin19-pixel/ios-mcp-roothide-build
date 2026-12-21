#import "MCPToolRegistry.h"
#import <math.h>

static NSDictionary<NSString *, NSNumber *> *MCPAnnot(BOOL ro, BOOL destr, BOOL idem, BOOL openW) {
    return @{
        @"readOnlyHint": @(ro),
        @"destructiveHint": @(destr),
        @"idempotentHint": @(idem),
        @"openWorldHint": @(openW),
    };
}

@implementation MCPToolRegistry

+ (NSArray<NSString *> *)v3NewToolNames {
    return @[
        @"app_snapshot",
        @"appstore_auth",
        @"appstore_cancel_downloads",
        @"appstore_status",
        @"auto_dismiss_popups",
        @"batch_actions",
        @"fill_target",
        @"get_notifications",
        @"handle_system_alert",
        @"observe_screen",
        @"tap_target",
        @"wait_for_condition",
        @"wait_for_otp",
        @"watch_notifications",
    ];
}

+ (NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *)annotationTable {
    static NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *table = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSMutableDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *m = [NSMutableDictionary dictionary];

        // --- 14 Net-New v3.0.0 Canonical Tools ---
        m[@"appstore_auth"]             = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"appstore_status"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"appstore_cancel_downloads"] = MCPAnnot(NO,  YES, YES, NO);
        m[@"observe_screen"]            = MCPAnnot(YES, NO,  YES, NO);
        m[@"tap_target"]                = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"fill_target"]               = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"batch_actions"]             = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"wait_for_condition"]        = MCPAnnot(YES, NO,  YES, NO);
        m[@"handle_system_alert"]       = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"auto_dismiss_popups"]       = MCPAnnot(NO,  NO,  YES, NO);
        m[@"watch_notifications"]       = MCPAnnot(NO,  NO,  YES, NO);
        m[@"get_notifications"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"wait_for_otp"]              = MCPAnnot(YES, NO,  YES, NO);
        m[@"app_snapshot"]              = MCPAnnot(NO,  NO,  NO,  NO);

        // --- 89 Clean-Room Core Tools ---
        // Hardware & UI read/wait
        m[@"get_screen_info"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"screenshot"]                = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_clipboard"]             = MCPAnnot(YES, NO,  YES, NO);
        m[@"list_apps"]                 = MCPAnnot(YES, NO,  YES, NO);
        m[@"list_running_apps"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_frontmost_app"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_ui_elements"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_element_at_point"]      = MCPAnnot(YES, NO,  YES, NO);
        m[@"ocr_screen"]                = MCPAnnot(YES, NO,  YES, NO);
        m[@"describe_screen"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"wait_for_element"]          = MCPAnnot(YES, NO,  YES, NO);
        m[@"wait_for_disappear"]        = MCPAnnot(YES, NO,  YES, NO);
        m[@"wait_until_texts"]          = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_device_info"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_brightness"]            = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_volume"]                = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_plist_value"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_app_info"]              = MCPAnnot(YES, NO,  YES, NO);
        m[@"list_dir"]                  = MCPAnnot(YES, NO,  YES, NO);
        m[@"read_file"]                 = MCPAnnot(YES, NO,  YES, NO);
        m[@"read_file_chunk"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"tail_file"]                 = MCPAnnot(YES, NO,  YES, NO);
        m[@"hash_file"]                 = MCPAnnot(YES, NO,  YES, NO);
        m[@"search_files"]              = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_syslog"]                = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_crash_logs"]            = MCPAnnot(YES, NO,  YES, NO);
        m[@"read_crash_log"]            = MCPAnnot(YES, NO,  YES, NO);
        m[@"symbolicate_crash"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"inspect_macho"]             = MCPAnnot(YES, NO,  YES, NO);
        m[@"query_sqlite"]              = MCPAnnot(YES, NO,  YES, NO);
        m[@"diagnose_roots"]            = MCPAnnot(YES, NO,  YES, NO);
        m[@"port_forward"]              = MCPAnnot(YES, NO,  YES, NO);
        m[@"probe_help"]                = MCPAnnot(YES, NO,  YES, NO);
        m[@"photos_list"]               = MCPAnnot(YES, NO,  YES, NO);
        m[@"photos_ensure"]             = MCPAnnot(YES, NO,  YES, NO);
        m[@"appstore_search_and_versions"] = MCPAnnot(YES, NO, YES, YES);
        m[@"appgroup_icloud_account_inspector"] = MCPAnnot(YES, NO, YES, NO);
        m[@"wireless_radio_recon_suite"] = MCPAnnot(YES, NO, YES, YES);
        m[@"human_pause"]               = MCPAnnot(YES, NO,  YES, NO);

        // Hardware/UI mutations
        m[@"press_volume_up"]           = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"press_volume_down"]         = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"press_power"]               = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"press_home"]                = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"wake_and_home"]             = MCPAnnot(NO,  NO,  YES, NO);
        m[@"toggle_mute"]               = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"tap_screen"]                = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"tap_element"]               = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"swipe_screen"]              = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"input_text"]                = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"type_text"]                 = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"press_key"]                 = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"long_press"]                = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"double_tap"]                = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"drag_and_drop"]             = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"open_url"]                  = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"set_clipboard"]             = MCPAnnot(NO,  NO,  YES, NO);
        m[@"set_brightness"]            = MCPAnnot(NO,  NO,  YES, NO);
        m[@"set_volume"]                = MCPAnnot(NO,  NO,  YES, NO);
        m[@"set_plist_value"]           = MCPAnnot(NO,  NO,  YES, NO);
        m[@"launch_app"]                = MCPAnnot(NO,  NO,  YES, NO);
        m[@"kill_app"]                  = MCPAnnot(NO,  YES, YES, NO);
        m[@"install_app"]               = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"uninstall_app"]             = MCPAnnot(NO,  YES, YES, NO);
        m[@"write_file"]                = MCPAnnot(NO,  YES, YES, NO);
        m[@"zip_download"]              = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"run_command"]               = MCPAnnot(NO,  YES, NO,  YES);
        m[@"diagnostics_collect"]       = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"respring"]                  = MCPAnnot(NO,  YES, YES, NO);
        m[@"device_reboot"]             = MCPAnnot(NO,  YES, YES, NO);
        m[@"session_force_unlock"]      = MCPAnnot(NO,  NO,  YES, NO);
        m[@"session_respawn"]           = MCPAnnot(NO,  YES, NO,  NO);
        m[@"tweak_build"]               = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"tweak_deploy"]              = MCPAnnot(NO,  YES, YES, NO);
        m[@"tweak_rollback"]            = MCPAnnot(NO,  YES, YES, NO);
        m[@"self_update"]               = MCPAnnot(NO,  YES, NO,  NO);
        m[@"appstore_install"]          = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"appstore_downgrade"]        = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"appstore_auto_rollback_diff"] = MCPAnnot(NO, NO, NO,  YES);
        m[@"checkpoint_app_state"]      = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"telephony_sms_otp_controller"] = MCPAnnot(NO, NO, NO, YES);
        m[@"gps_motion_sensor_teleporter"] = MCPAnnot(NO, NO, YES, NO);
        m[@"apns_notification_deeplink_bus"] = MCPAnnot(NO, NO, NO, YES);
        m[@"human_touch_physics_and_stream"] = MCPAnnot(NO, NO, NO, NO);
        m[@"background_immortality_governor"] = MCPAnnot(NO, NO, YES, NO);
        m[@"media_upload"]              = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"photos_import"]             = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"photos_import_file"]        = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"photos_clear"]              = MCPAnnot(NO,  YES, YES, NO);
        m[@"wan_cellular_controller"]   = MCPAnnot(NO,  NO,  NO,  YES);

        // --- Private / Extension / Alias Tools (TOOL_INVENTORY.md parity) ---
        m[@"read_memory"]               = MCPAnnot(YES, NO,  YES, NO);
        m[@"write_memory"]              = MCPAnnot(NO,  YES, YES, NO);
        m[@"search_memory"]             = MCPAnnot(YES, NO,  YES, NO);
        m[@"list_memory_regions"]       = MCPAnnot(YES, NO,  YES, NO);
        m[@"dump_entitlements"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"patch_entitlements"]        = MCPAnnot(NO,  YES, YES, NO);
        m[@"inject_dylib"]              = MCPAnnot(NO,  YES, NO,  NO);
        m[@"remove_dylib"]              = MCPAnnot(NO,  YES, YES, NO);
        m[@"dump_classes"]              = MCPAnnot(YES, NO,  YES, NO);
        m[@"get_keychain_item"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"set_keychain_item"]         = MCPAnnot(NO,  NO,  YES, NO);
        m[@"delete_keychain_item"]      = MCPAnnot(NO,  YES, YES, NO);
        m[@"bypass_pinning"]            = MCPAnnot(NO,  YES, YES, NO);
        m[@"restore_pinning"]           = MCPAnnot(NO,  YES, YES, NO);
        m[@"start_capture"]             = MCPAnnot(NO,  NO,  YES, NO);
        m[@"stop_capture"]              = MCPAnnot(NO,  NO,  YES, NO);
        m[@"get_captured_requests"]     = MCPAnnot(YES, NO,  YES, NO);
        m[@"dump_il2cpp"]               = MCPAnnot(YES, NO,  YES, NO);
        m[@"inject_frida_gadget"]       = MCPAnnot(NO,  YES, NO,  NO);
        m[@"remove_frida_gadget"]       = MCPAnnot(NO,  YES, YES, NO);
        m[@"frida_rpc_call"]            = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"scrub_gadget_binary"]       = MCPAnnot(NO,  YES, YES, NO);
        m[@"configure_frida_stealth"]   = MCPAnnot(NO,  NO,  YES, NO);
        m[@"get_frida_stealth_status"]  = MCPAnnot(YES, NO,  YES, NO);
        m[@"frida_anti_detection_probe"] = MCPAnnot(YES, NO, YES, NO);
        m[@"frida_list_modules"]        = MCPAnnot(YES, NO,  YES, NO);
        m[@"frida_hook_objc"]           = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"frida_memory_scan"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_inject"]             = MCPAnnot(NO,  YES, NO,  NO);
        m[@"engine_remove"]             = MCPAnnot(NO,  YES, YES, NO);
        m[@"engine_ping"]               = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_modules"]            = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_classes"]            = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_describe_class"]     = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_hook_objc"]          = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"engine_hook_events"]        = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_unhook"]             = MCPAnnot(NO,  NO,  YES, NO);
        m[@"engine_invoke"]             = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"engine_get_ivar"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_set_ivar"]           = MCPAnnot(NO,  YES, YES, NO);
        m[@"engine_prepare_native_hook"] = MCPAnnot(YES, NO, YES, NO);
        m[@"engine_hook_native"]        = MCPAnnot(NO,  YES, NO,  NO);
        m[@"engine_start_capture"]      = MCPAnnot(NO,  NO,  YES, NO);
        m[@"engine_get_requests"]       = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_stop_capture"]       = MCPAnnot(NO,  NO,  YES, NO);
        m[@"engine_call"]               = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"engine_read_memory"]        = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_write_memory"]       = MCPAnnot(NO,  YES, YES, NO);
        m[@"engine_search_memory"]      = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_eval_js"]            = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"engine_trace_crypto"]       = MCPAnnot(NO,  NO,  YES, NO);
        m[@"engine_get_crypto_events"]  = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_stop_crypto"]        = MCPAnnot(NO,  NO,  YES, NO);
        m[@"engine_hook_quic_http3"]    = MCPAnnot(NO,  NO,  YES, NO);
        m[@"engine_decode_protobuf"]    = MCPAnnot(YES, NO,  YES, NO);
        m[@"engine_replay_request"]     = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"decrypt_app_ipa"]           = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"decompile_function"]        = MCPAnnot(YES, NO,  YES, NO);
        m[@"decompile_objc_method"]     = MCPAnnot(YES, NO,  YES, NO);
        m[@"find_xrefs_to"]             = MCPAnnot(YES, NO,  YES, NO);
        m[@"hardware_breakpoint_hook"]  = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"dump_swift_metadata"]       = MCPAnnot(YES, NO,  YES, NO);
        m[@"extract_dyld_shared_cache"] = MCPAnnot(NO,  NO,  YES, NO);
        m[@"inspect_hermes_flutter"]    = MCPAnnot(YES, NO,  YES, NO);
        m[@"inspect_js_bundle"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"decode_js_bundle"]          = MCPAnnot(YES, NO,  YES, NO);
        m[@"list_hermes_decoders"]      = MCPAnnot(YES, NO,  YES, NO);
        m[@"trace_crypto_primitives"]   = MCPAnnot(NO,  NO,  YES, NO);
        m[@"get_crypto_events"]         = MCPAnnot(YES, NO,  YES, NO);
        m[@"hook_quic_http3"]           = MCPAnnot(NO,  NO,  YES, NO);
        m[@"decode_protobuf"]           = MCPAnnot(YES, NO,  YES, NO);
        m[@"replay_request_native"]     = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"tls_ja3_ja4_http2_cloak"]   = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"stealth_syscall_shield"]    = MCPAnnot(NO,  NO,  YES, NO);
        m[@"spoof_device_fingerprint"]  = MCPAnnot(NO,  NO,  YES, NO);
        m[@"kernel_proc_cloak"]         = MCPAnnot(NO,  NO,  YES, NO);
        m[@"proxy_vpn_network_cloak"]   = MCPAnnot(NO,  NO,  YES, NO);
        m[@"hardware_canvas_gpu_audio_randomizer"] = MCPAnnot(NO, NO, YES, NO);
        m[@"behavioral_biometrics_ghost_player"] = MCPAnnot(NO, NO, NO, NO);
        m[@"perimeterx_akamai_datadome_kasada_tap"] = MCPAnnot(NO, NO, NO, YES);
        m[@"threatmetrix_sardine_forter_seon_neutralizer"] = MCPAnnot(NO, NO, YES, NO);
        m[@"apple_app_attest_devicecheck_bridge"] = MCPAnnot(NO, NO, NO, YES);
        m[@"sync_fraud_persona"]        = MCPAnnot(NO,  NO,  YES, NO);
        m[@"objc_swizzle_and_dladdr_integrity_cloak"] = MCPAnnot(NO, NO, YES, NO);
        m[@"thread_mach_port_and_stack_cloaker"] = MCPAnnot(NO, NO, YES, NO);
        m[@"wipe_fraud_canaries"]       = MCPAnnot(NO,  YES, YES, NO);
        m[@"apply_fraud_persona"]       = MCPAnnot(NO,  YES, NO,  NO);
        m[@"audit_fraud_surface"]       = MCPAnnot(YES, NO,  YES, NO);
        m[@"virtual_camera_and_mic_feed"] = MCPAnnot(NO, NO, NO, NO);
        m[@"biometric_passkey_se_vault"] = MCPAnnot(NO, NO, NO, NO);
        m[@"webkit_cdp_dom_bridge"]     = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"xpc_mach_ipc_sniffer_fuzzer"] = MCPAnnot(NO, NO, NO, NO);
        m[@"fs_io_and_iokit_tracer"]    = MCPAnnot(NO,  NO,  YES, NO);
        m[@"set_otp"]                   = MCPAnnot(NO,  NO,  NO,  NO);
        m[@"tiktok_open_search"]        = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"tiktok_inbox"]              = MCPAnnot(YES, NO,  YES, YES);
        m[@"tiktok_reply"]              = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"tiktok_im"]                 = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"tiktok_posts"]              = MCPAnnot(YES, NO,  YES, YES);
        m[@"tiktok_sign"]               = MCPAnnot(NO,  NO,  NO,  YES);
        m[@"net_enable"]                = MCPAnnot(NO,  NO,  YES, NO);
        m[@"net_disable"]               = MCPAnnot(NO,  NO,  YES, NO);
        m[@"net_clear"]                 = MCPAnnot(NO,  YES, YES, NO);
        m[@"net_status"]                = MCPAnnot(YES, NO,  YES, NO);
        m[@"net_dump"]                  = MCPAnnot(YES, NO,  YES, NO);

        table = [m copy];
    });
    return table;
}

+ (NSDictionary<NSString *, NSNumber *> *)defaultAnnotationsForToolNamed:(NSString *)toolName {
    if (!toolName.length) return MCPAnnot(NO, NO, NO, NO);
    NSDictionary<NSString *, NSNumber *> *exact = [self annotationTable][toolName];
    if (exact) return exact;

    NSString *lower = toolName.lowercaseString;
    if ([lower hasPrefix:@"delete_"] || [lower hasPrefix:@"remove_"] ||
        [lower hasPrefix:@"uninstall_"] || [lower hasPrefix:@"kill_"] ||
        [lower hasPrefix:@"wipe_"] || [lower hasPrefix:@"clear_"] ||
        [lower hasPrefix:@"reset_"] || [lower hasPrefix:@"cancel_"] ||
        [lower containsString:@"_delete"] || [lower containsString:@"_clear"] ||
        [lower containsString:@"_remove"]) {
        return MCPAnnot(NO, YES, YES, NO);
    }
    if ([lower hasPrefix:@"get_"] || [lower hasPrefix:@"list_"] ||
        [lower hasPrefix:@"read_"] || [lower hasPrefix:@"dump_"] ||
        [lower hasPrefix:@"inspect_"] || [lower hasPrefix:@"describe_"] ||
        [lower hasPrefix:@"observe_"] || [lower hasPrefix:@"search_"] ||
        [lower hasPrefix:@"find_"] || [lower hasPrefix:@"hash_"] ||
        [lower hasPrefix:@"tail_"] || [lower hasPrefix:@"wait_"] ||
        [lower hasPrefix:@"decode_"] || [lower hasPrefix:@"symbolicate_"] ||
        [lower hasPrefix:@"audit_"] || [lower hasPrefix:@"diagnose_"] ||
        [lower hasPrefix:@"probe_"] || [lower hasPrefix:@"check_"] ||
        [lower hasSuffix:@"_status"] || [lower hasSuffix:@"_list"]) {
        return MCPAnnot(YES, NO, YES, NO);
    }
    return MCPAnnot(NO, NO, NO, NO);
}

+ (NSArray<NSDictionary *> *)annotatedToolDefinitionsFromRaw:(NSArray<NSDictionary *> *)rawTools {
    if (![rawTools isKindOfClass:[NSArray class]] || rawTools.count == 0) {
        return @[];
    }
    NSMutableArray<NSDictionary *> *out = [NSMutableArray arrayWithCapacity:rawTools.count];
    for (id item in rawTools) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *tool = (NSDictionary *)item;
        NSString *name = [tool[@"name"] isKindOfClass:[NSString class]] ? tool[@"name"] : @"";
        NSDictionary<NSString *, NSNumber *> *defaults = [self defaultAnnotationsForToolNamed:name];
        NSMutableDictionary *mergedAnnotations = [defaults mutableCopy];
        if ([tool[@"annotations"] isKindOfClass:[NSDictionary class]]) {
            NSDictionary *existing = tool[@"annotations"];
            [existing enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
                if ([key isKindOfClass:[NSString class]] && val && val != [NSNull null]) {
                    mergedAnnotations[key] = val;
                }
            }];
        }
        NSMutableDictionary *updated = [tool mutableCopy];
        updated[@"annotations"] = [mergedAnnotations copy];
        [out addObject:[updated copy]];
    }
    return [out copy];
}

#pragma mark - Response Projection

static NSSet<NSString *> *MCPCompactDroppedKeys(void) {
    static NSSet<NSString *> *keys = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        keys = [NSSet setWithArray:@[
            @"raw_ax", @"rawAx", @"ax_raw", @"icon_data", @"iconBase64",
            @"description_full", @"entitlements_raw", @"raw_xml",
            @"debug_trace", @"debugTrace", @"stack_raw", @"children_raw"
        ]];
    });
    return keys;
}

static NSSet<NSString *> *MCPListEnvelopeKeys(void) {
    static NSSet<NSString *> *keys = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        keys = [NSSet setWithArray:@[
            @"apps", @"targets", @"elements", @"notifications",
            @"logs", @"crashes", @"items", @"results", @"entries", @"files"
        ]];
    });
    return keys;
}

static id MCPCompactObjectRecursive(id obj, NSSet<NSString *> *droppedKeys) {
    if (!obj || obj == [NSNull null]) return nil;
    if ([obj isKindOfClass:[NSArray class]]) {
        NSMutableArray *arr = [NSMutableArray arrayWithCapacity:[(NSArray *)obj count]];
        for (id elem in (NSArray *)obj) {
            id compacted = MCPCompactObjectRecursive(elem, droppedKeys);
            if (compacted) [arr addObject:compacted];
        }
        return arr;
    }
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *dict = [NSMutableDictionary dictionary];
        [(NSDictionary *)obj enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
            if ([key isKindOfClass:[NSString class]] && [droppedKeys containsObject:key]) {
                return;
            }
            id compacted = MCPCompactObjectRecursive(val, droppedKeys);
            if (!compacted) return;
            if ([compacted isKindOfClass:[NSString class]] && [(NSString *)compacted length] == 0) return;
            if ([compacted isKindOfClass:[NSArray class]] && [(NSArray *)compacted count] == 0) return;
            if ([compacted isKindOfClass:[NSDictionary class]] && [(NSDictionary *)compacted count] == 0) return;
            dict[key] = compacted;
        }];
        return dict;
    }
    return obj;
}

static NSDictionary *MCPFilterDictFields(NSDictionary *dict, NSSet<NSString *> *fieldSet) {
    NSMutableDictionary *filtered = [NSMutableDictionary dictionary];
    [dict enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
        if ([key isKindOfClass:[NSString class]] && [fieldSet containsObject:key]) {
            filtered[key] = val;
        }
    }];
    return filtered;
}

+ (id)projectResponseObject:(id)obj
                    compact:(BOOL)compact
                     fields:(NSArray<NSString *> * _Nullable)fields {
    if (!obj || obj == [NSNull null]) return @{};

    NSMutableSet<NSString *> *fieldSet = nil;
    if ([fields isKindOfClass:[NSArray class]] && fields.count > 0) {
        fieldSet = [NSMutableSet set];
        for (id f in fields) {
            if ([f isKindOfClass:[NSString class]] && [f length] > 0) {
                [fieldSet addObject:f];
            }
        }
        if (fieldSet.count == 0) fieldSet = nil;
    }

    id result = obj;
    if (fieldSet) {
        if ([obj isKindOfClass:[NSArray class]]) {
            NSMutableArray *projected = [NSMutableArray arrayWithCapacity:[(NSArray *)obj count]];
            for (id item in (NSArray *)obj) {
                if ([item isKindOfClass:[NSDictionary class]]) {
                    [projected addObject:MCPFilterDictFields((NSDictionary *)item, fieldSet)];
                } else {
                    [projected addObject:item];
                }
            }
            result = projected;
        } else if ([obj isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dict = (NSDictionary *)obj;
            NSSet<NSString *> *listKeys = MCPListEnvelopeKeys();
            BOOL matchedEnvelopeList = NO;
            NSMutableDictionary *env = [dict mutableCopy];
            for (NSString *lk in listKeys) {
                if ([dict[lk] isKindOfClass:[NSArray class]]) {
                    matchedEnvelopeList = YES;
                    NSMutableArray *projList = [NSMutableArray arrayWithCapacity:[(NSArray *)dict[lk] count]];
                    for (id item in (NSArray *)dict[lk]) {
                        if ([item isKindOfClass:[NSDictionary class]]) {
                            [projList addObject:MCPFilterDictFields((NSDictionary *)item, fieldSet)];
                        } else {
                            [projList addObject:item];
                        }
                    }
                    env[lk] = projList;
                }
            }
            result = matchedEnvelopeList ? [env copy] : MCPFilterDictFields(dict, fieldSet);
        }
    }

    if (compact) {
        id compacted = MCPCompactObjectRecursive(result, MCPCompactDroppedKeys());
        return compacted ?: ([obj isKindOfClass:[NSArray class]] ? @[] : @{});
    }
    return result;
}

#pragma mark - MCP 2025-11-25 Progress Notification

+ (nullable NSDictionary *)progressNotificationPayloadForToken:(id)token
                                                      progress:(double)progress
                                                         total:(double)total
                                                       message:(NSString * _Nullable)message {
    if (!token || token == [NSNull null]) return nil;
    if (![token isKindOfClass:[NSString class]] && ![token isKindOfClass:[NSNumber class]]) {
        return nil;
    }
    NSMutableDictionary *params = [NSMutableDictionary dictionary];
    params[@"progressToken"] = token;
    params[@"progress"] = @(isfinite(progress) ? progress : 0.0);
    if (isfinite(total) && total > 0.0) {
        params[@"total"] = @(total);
    }
    if ([message isKindOfClass:[NSString class]] && message.length > 0) {
        params[@"message"] = message;
    }
    return @{
        @"jsonrpc": @"2.0",
        @"method": @"notifications/progress",
        @"params": [params copy]
    };
}

@end
