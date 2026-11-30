//! options.c, usage.c and the parts of popt rsync uses: the option table, parse_arguments(),
//! the refuse-options machinery, server_options() and the hostspec parser.

use crate::core::*;
use crate::rs::Rs;
use crate::{bail, bfmt};

pub const INFO_BACKUP: usize = 0;
pub const INFO_COPY: usize = 1;
pub const INFO_DEL: usize = 2;
pub const INFO_FLIST: usize = 3;
pub const INFO_MISC: usize = 4;
pub const INFO_MOUNT: usize = 5;
pub const INFO_NAME: usize = 6;
pub const INFO_NONREG: usize = 7;
pub const INFO_PROGRESS: usize = 8;
pub const INFO_REMOVE: usize = 9;
pub const INFO_SKIP: usize = 10;
pub const INFO_STATS: usize = 11;
pub const INFO_SYMSAFE: usize = 12;
pub const COUNT_INFO: usize = 13;

pub const DEBUG_ACL: usize = 0;
pub const DEBUG_BACKUP: usize = 1;
pub const DEBUG_BIND: usize = 2;
pub const DEBUG_CHDIR: usize = 3;
pub const DEBUG_CONNECT: usize = 4;
pub const DEBUG_CMD: usize = 5;
pub const DEBUG_DEL: usize = 6;
pub const DEBUG_DELTASUM: usize = 7;
pub const DEBUG_DUP: usize = 8;
pub const DEBUG_EXIT: usize = 9;
pub const DEBUG_FILTER: usize = 10;
pub const DEBUG_FLIST: usize = 11;
pub const DEBUG_FUZZY: usize = 12;
pub const DEBUG_GENR: usize = 13;
pub const DEBUG_HASH: usize = 14;
pub const DEBUG_HLINK: usize = 15;
pub const DEBUG_ICONV: usize = 16;
pub const DEBUG_IO: usize = 17;
pub const DEBUG_NSTR: usize = 18;
pub const DEBUG_OWN: usize = 19;
pub const DEBUG_PROTO: usize = 20;
pub const DEBUG_RECV: usize = 21;
pub const DEBUG_SEND: usize = 22;
pub const DEBUG_TIME: usize = 23;
pub const COUNT_DEBUG: usize = 24;

pub const OPT_SERVER: i32 = 1000;
pub const OPT_DAEMON: i32 = 1001;
pub const OPT_SENDER: i32 = 1002;
pub const OPT_EXCLUDE: i32 = 1003;
pub const OPT_EXCLUDE_FROM: i32 = 1004;
pub const OPT_FILTER: i32 = 1005;
pub const OPT_COMPARE_DEST: i32 = 1006;
pub const OPT_COPY_DEST: i32 = 1007;
pub const OPT_LINK_DEST: i32 = 1008;
pub const OPT_HELP: i32 = 1009;
pub const OPT_INCLUDE: i32 = 1010;
pub const OPT_INCLUDE_FROM: i32 = 1011;
pub const OPT_MODIFY_WINDOW: i32 = 1012;
pub const OPT_MIN_SIZE: i32 = 1013;
pub const OPT_CHMOD: i32 = 1014;
pub const OPT_READ_BATCH: i32 = 1015;
pub const OPT_WRITE_BATCH: i32 = 1016;
pub const OPT_ONLY_WRITE_BATCH: i32 = 1017;
pub const OPT_MAX_SIZE: i32 = 1018;
pub const OPT_NO_D: i32 = 1019;
pub const OPT_APPEND: i32 = 1020;
pub const OPT_NO_ICONV: i32 = 1021;
pub const OPT_INFO: i32 = 1022;
pub const OPT_DEBUG: i32 = 1023;
pub const OPT_BLOCK_SIZE: i32 = 1024;
pub const OPT_USERMAP: i32 = 1025;
pub const OPT_GROUPMAP: i32 = 1026;
pub const OPT_CHOWN: i32 = 1027;
pub const OPT_BWLIMIT: i32 = 1028;
pub const OPT_STDERR: i32 = 1029;
pub const OPT_OLD_COMPRESS: i32 = 1030;
pub const OPT_NEW_COMPRESS: i32 = 1031;
pub const OPT_NO_COMPRESS: i32 = 1032;
pub const OPT_OLD_ARGS: i32 = 1033;
pub const OPT_STOP_AFTER: i32 = 1034;
pub const OPT_STOP_AT: i32 = 1035;
pub const OPT_NICE: i32 = 1036;
pub const OPT_NO_NICE: i32 = 1037;
pub const OPT_REFUSED_BASE: i32 = 9000;

const MAX_DAEMON_COMPRESSION_THREADS: i32 = 8;
pub const DEFAULT_MAX_ALLOC: usize = 1024 * 1024 * 1024;
const MAX_BATCH_NAME_LEN: usize = 256;
const MAX_OUT_LEVEL: i32 = 4;

const POPT_ERROR_NOARG: i32 = -10;
const POPT_ERROR_BADOPT: i32 = -11;
const POPT_ERROR_UNWANTEDARG: i32 = -12;
const POPT_ERROR_OPTSTOODEEP: i32 = -13;
const POPT_ERROR_BADNUMBER: i32 = -17;
const POPT_ERROR_OVERFLOW: i32 = -18;

fn popt_strerror(e: i32) -> &'static str {
    match e {
        POPT_ERROR_NOARG => "missing argument",
        POPT_ERROR_UNWANTEDARG => "option does not take an argument",
        POPT_ERROR_BADOPT => "unknown option",
        POPT_ERROR_OPTSTOODEEP => "aliases nested too deeply",
        POPT_ERROR_BADNUMBER => "invalid numeric value",
        POPT_ERROR_OVERFLOW => "number too large or too small",
        -15 => "error in parameter quoting",
        _ => "unknown error",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArgInfo {
    None,
    Val,
    Int,
    Str,
    BitSet,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dst {
    No,
    Allow8bitChars,
    AllowIncRecurse,
    AlwaysChecksum,
    AmRoot,
    AmServer,
    AppendMode,
    BackupDir,
    BackupSuffix,
    BatchName,
    BindAddress,
    BlockingIo,
    Bwlimit,
    BwlimitArg,
    ChecksumChoice,
    ChecksumSeed,
    CompressChoice,
    ConfigFile,
    ConfineRoot,
    ConnectTimeout,
    CopyAs,
    CopyDevices,
    CopyDirlinks,
    CopyLinks,
    CopyUnsafeLinks,
    CvsExclude,
    DaemonBwlimit,
    DaemonOpt,
    DefaultAfHint,
    DelaySymlinks,
    DelayUpdates,
    DeleteAfter,
    DeleteBefore,
    DeleteDuring,
    DeleteExcluded,
    DeleteMode,
    DoCompressionLevel,
    DoCompressionThreads,
    DoFsync,
    DoProgress,
    DoStats,
    DropDevices,
    DryRun,
    EarlyInputFile,
    EolNulls,
    FilesFrom,
    ForceDelete,
    FuzzyBasis,
    HumanReadable,
    IconvOpt,
    IgnoreErrors,
    IgnoreExisting,
    IgnoreNonExisting,
    IgnoreTimes,
    ImpliedDirs,
    Inplace,
    InsecureLinks,
    IoTimeout,
    ItemizeChanges,
    KeepDirlinks,
    KeepPartial,
    ListOnly,
    LogfileFormat,
    LogfileName,
    MakeBackups,
    MaxAllocArg,
    MaxDelete,
    MaxSizeArg,
    MinSizeArg,
    MissingArgs,
    MkpathDestArg,
    ModifyWindow,
    Msgs2stderr,
    MungeSymlinks,
    NoDetach,
    NumericIds,
    OldStyleArgs,
    OmitDirTimes,
    OmitLinkTimes,
    OneFileSystem,
    OpenNoatime,
    OutbufMode,
    OutputMotd,
    PartialDir,
    PasswordFile,
    PreallocateFiles,
    PreserveAcls,
    PreserveAtimes,
    PreserveCrtimes,
    PreserveDevices,
    PreserveExecutability,
    PreserveGid,
    PreserveHardLinks,
    PreserveLinks,
    PreserveMtimes,
    PreservePerms,
    PreserveSpecials,
    PreserveUid,
    PreserveXattrs,
    ProtectArgs,
    ProtocolVersion,
    PruneEmptyDirs,
    Recurse,
    RelativePaths,
    RemoveSourceFiles,
    RsyncPath,
    RsyncPort,
    SafeSymlinks,
    ShellCmd,
    SizeOnly,
    SkipCompress,
    Sockopts,
    SparseFiles,
    StdoutFormat,
    Tmpdir,
    TrustSender,
    UpdateOnly,
    UseQsort,
    Verbose,
    WholeFile,
    WriteDevices,
    XferDirs,
}

/// One popt row.  `descrip` is rsync's own (ab)use of the field for refusals.
#[derive(Clone, Debug)]
pub struct PoptOpt {
    pub long: Option<&'static str>,
    pub short: u8,
    pub arg: ArgInfo,
    pub dst: Dst,
    pub val: i32,
    pub descrip: [u8; 2],
}

impl PoptOpt {
    pub fn new(long: Option<&'static str>, short: u8, arg: ArgInfo, dst: Dst, val: i32) -> Self {
        PoptOpt { long, short, arg, dst, val, descrip: *b"  " }
    }
}

#[derive(Clone)]
pub struct OutputWord {
    pub name: &'static str,
    pub help: &'static str,
    pub where_: u8,
    pub priority: u8,
}

const W_CLI: u8 = 1 << 0;
const W_SRV: u8 = 1 << 1;
const W_SND: u8 = 1 << 2;
const W_REC: u8 = 1 << 3;

const DEFAULT_PRIORITY: u8 = 0;
const HELP_PRIORITY: u8 = 1;
const USER_PRIORITY: u8 = 2;
const LIMIT_PRIORITY: u8 = 3;

fn info_words_init() -> Vec<OutputWord> {
    let w = |name, where_, help| OutputWord { name, help, where_, priority: 0 };
    vec![
        w("BACKUP", W_REC, "Mention files backed up"),
        w("COPY", W_REC, "Mention files copied locally on the receiving side"),
        w("DEL", W_REC, "Mention deletions on the receiving side"),
        w("FLIST", W_CLI, "Mention file-list receiving/sending (levels 1-2)"),
        w("MISC", W_SND | W_REC, "Mention miscellaneous information (levels 1-2)"),
        w("MOUNT", W_SND | W_REC, "Mention mounts that were found or skipped"),
        w("NAME", W_SND | W_REC, "Mention 1) updated file/dir names, 2) unchanged names"),
        w("NONREG", W_REC, "Mention skipped non-regular files (default 1, 0 disables)"),
        w("PROGRESS", W_CLI, "Mention 1) per-file progress or 2) total transfer progress"),
        w("REMOVE", W_SND, "Mention files removed on the sending side"),
        w("SKIP", W_REC, "Mention files skipped due to transfer overrides (levels 1-2)"),
        w("STATS", W_CLI | W_SRV, "Mention statistics at end of run (levels 1-3)"),
        w("SYMSAFE", W_SND | W_REC, "Mention symlinks that are unsafe"),
    ]
}

fn debug_words_init() -> Vec<OutputWord> {
    let w = |name, where_, help| OutputWord { name, help, where_, priority: 0 };
    vec![
        w("ACL", W_SND | W_REC, "Debug extra ACL info"),
        w("BACKUP", W_REC, "Debug backup actions (levels 1-2)"),
        w("BIND", W_CLI, "Debug socket bind actions"),
        w("CHDIR", W_CLI | W_SRV, "Debug when the current directory changes"),
        w("CONNECT", W_CLI, "Debug connection events (levels 1-2)"),
        w("CMD", W_CLI, "Debug commands+options that are issued (levels 1-2)"),
        w("DEL", W_REC, "Debug delete actions (levels 1-3)"),
        w("DELTASUM", W_SND | W_REC, "Debug delta-transfer checksumming (levels 1-4)"),
        w("DUP", W_REC, "Debug weeding of duplicate names"),
        w("EXIT", W_CLI | W_SRV, "Debug exit events (levels 1-3)"),
        w("FILTER", W_SND | W_REC, "Debug filter actions (levels 1-3)"),
        w("FLIST", W_SND | W_REC, "Debug file-list operations (levels 1-4)"),
        w("FUZZY", W_REC, "Debug fuzzy scoring (levels 1-2)"),
        w("GENR", W_REC, "Debug generator functions"),
        w("HASH", W_SND | W_REC, "Debug hashtable code"),
        w("HLINK", W_SND | W_REC, "Debug hard-link actions (levels 1-3)"),
        w("ICONV", W_CLI | W_SRV, "Debug iconv character conversions (levels 1-2)"),
        w("IO", W_CLI | W_SRV, "Debug I/O routines (levels 1-4)"),
        w("NSTR", W_CLI | W_SRV, "Debug negotiation strings"),
        w("OWN", W_REC, "Debug ownership changes in users & groups (levels 1-2)"),
        w("PROTO", W_CLI | W_SRV, "Debug protocol information"),
        w("RECV", W_REC, "Debug receiver functions"),
        w("SEND", W_SND, "Debug sender functions"),
        w("TIME", W_REC, "Debug setting of modified times (levels 1-2)"),
    ]
}

const DEBUG_VERBOSITY: [Option<&str>; 6] = [
    None,
    None,
    Some("BIND,CMD,CONNECT,DEL,DELTASUM,DUP,FILTER,FLIST,ICONV"),
    Some("ACL,BACKUP,CONNECT2,DELTASUM2,DEL2,EXIT,FILTER2,FLIST2,FUZZY,GENR,OWN,RECV,SEND,TIME"),
    Some("CMD2,DELTASUM3,DEL3,EXIT2,FLIST3,ICONV2,OWN2,PROTO,TIME2"),
    Some("CHDIR,DELTASUM4,FLIST4,FUZZY2,HASH,HLINK"),
];
const INFO_VERBOSITY: [Option<&str>; 6] = [
    Some("NONREG"),
    Some("COPY,DEL,FLIST,MISC,NAME,STATS,SYMSAFE"),
    Some("BACKUP,MISC2,MOUNT,NAME2,REMOVE,SKIP"),
    None,
    None,
    None,
];
const MAX_VERBOSITY: i32 = 5;

/// The globals of options.c.
#[derive(Clone)]
pub struct Opts {
    pub make_backups: i32,
    pub whole_file: i32,
    pub append_mode: i32,
    pub keep_dirlinks: i32,
    pub copy_dirlinks: i32,
    pub copy_links: i32,
    pub copy_devices: i32,
    pub write_devices: i32,
    pub preserve_links: i32,
    pub preserve_hard_links: i32,
    pub preserve_acls: i32,
    pub preserve_xattrs: i32,
    pub preserve_perms: i32,
    pub preserve_executability: i32,
    pub preserve_devices: i32,
    pub preserve_specials: i32,
    pub drop_devices: i32,
    pub confine_root: Option<Bytes>,
    pub confine_rootlen: usize,
    pub preserve_uid: i32,
    pub preserve_gid: i32,
    pub preserve_mtimes: i32,
    pub preserve_atimes: i32,
    pub preserve_crtimes: i32,
    pub omit_dir_times: i32,
    pub omit_link_times: i32,
    pub trust_sender: i32,
    pub update_only: i32,
    pub open_noatime: i32,
    pub cvs_exclude: i32,
    pub dry_run: i32,
    pub do_xfers: i32,
    pub do_fsync: i32,
    pub ignore_times: i32,
    pub delete_mode: i32,
    pub delete_during: i32,
    pub delete_before: i32,
    pub delete_after: i32,
    pub delete_excluded: i32,
    pub remove_source_files: i32,
    pub one_file_system: i32,
    pub sparse_files: i32,
    pub preallocate_files: i32,
    pub do_compression: i32,
    pub do_compression_level: i32,
    pub do_compression_threads: i32,
    pub am_root: i32,
    pub am_server: i32,
    pub am_sender: i32,
    pub am_starting_up: i32,
    pub relative_paths: i32,
    pub implied_dirs: i32,
    pub missing_args: i32,
    pub numeric_ids: i32,
    pub msgs2stderr: i32,
    pub saw_stderr_opt: i32,
    pub allow_8bit_chars: i32,
    pub force_delete: i32,
    pub io_timeout: i32,
    pub prune_empty_dirs: i32,
    pub use_qsort: i32,
    pub files_from: Option<Bytes>,
    pub filesfrom_fd: i32,
    pub filesfrom_host: Option<Bytes>,
    pub eol_nulls: i32,
    pub protect_args: i32,
    pub old_style_args: i32,
    pub human_readable: i32,
    pub recurse: i32,
    pub mkpath_dest_arg: i32,
    pub allow_inc_recurse: i32,
    pub xfer_dirs: i32,
    pub am_daemon: i32,
    pub am_chrooted: i32,
    pub connect_timeout: i32,
    pub keep_partial: i32,
    pub safe_symlinks: i32,
    pub copy_unsafe_links: i32,
    pub insecure_links: i32,
    pub munge_symlinks: i32,
    pub use_secure_symlinks: i32,
    pub size_only: i32,
    pub daemon_bwlimit: i32,
    pub bwlimit: i32,
    pub fuzzy_basis: i32,
    pub ignore_existing: i32,
    pub ignore_non_existing: i32,
    pub need_messages_from_generator: i32,
    pub max_delete: i32,
    pub max_size: i64,
    pub min_size: i64,
    pub ignore_errors: i32,
    pub modify_window: i32,
    pub blocking_io: i32,
    pub checksum_seed: i32,
    pub inplace: i32,
    pub delay_updates: i32,
    pub delay_symlinks: i32,
    pub block_size: i32,
    pub stop_at_utime: i64,
    pub skip_compress: Option<Bytes>,
    pub copy_as: Option<Bytes>,
    pub dparam_list: Vec<Bytes>,
    pub default_af_hint: i32,
    pub no_detach: i32,
    pub write_batch: i32,
    pub read_batch: i32,
    pub backup_dir_len: i32,
    pub backup_suffix_len: usize,
    pub backup_dir_remainder: usize,
    pub backup_suffix: Option<Bytes>,
    pub tmpdir: Option<Bytes>,
    pub partial_dir: Option<Bytes>,
    pub partial_dir_is_tmp: bool,
    pub basis_dir: Vec<Bytes>,
    pub config_file: Option<Bytes>,
    pub shell_cmd: Option<Bytes>,
    pub logfile_name: Option<Bytes>,
    pub logfile_format: Option<Bytes>,
    pub stdout_format: Option<Bytes>,
    pub password_file: Option<Bytes>,
    pub early_input_file: Option<Bytes>,
    pub rsync_path: Bytes,
    pub backup_dir: Option<Bytes>,
    pub backup_dir_buf: Bytes,
    pub sockopts: Option<Bytes>,
    pub usermap: Option<Bytes>,
    pub groupmap: Option<Bytes>,
    pub rsync_port: i32,
    pub alt_dest_type: i32,
    pub max_alloc_arg: Option<Bytes>,
    pub remote_options: Vec<Bytes>,
    pub checksum_choice: Option<Bytes>,
    pub compress_choice: Option<Bytes>,
    pub quiet: i32,
    pub output_motd: i32,
    pub log_before_transfer: i32,
    pub stdout_format_has_i: i32,
    pub stdout_format_has_o_or_i: i32,
    pub logfile_format_has_i: i32,
    pub logfile_format_has_o_or_i: i32,
    pub always_checksum: i32,
    pub list_only: i32,
    pub batch_name: Option<Bytes>,
    pub need_unsorted_flist: i32,
    pub iconv_opt: Option<Bytes>,
    pub chmod_modes: Option<crate::chmod::ChmodModes>,
    pub info_levels: [i16; COUNT_INFO],
    pub debug_levels: [i16; COUNT_DEBUG],
    pub verbose: i32,
    pub do_stats: i32,
    pub do_progress: i32,
    pub daemon_opt: i32,
    pub f_option_cnt: i32,
    pub modify_window_set: bool,
    pub itemize_changes: i32,
    pub refused_delete: i32,
    pub refused_archive_part: i32,
    pub refused_compress: i32,
    pub refused_partial: i32,
    pub refused_progress: i32,
    pub refused_delete_before: i32,
    pub refused_delete_during: i32,
    pub refused_inplace: i32,
    pub refused_no_iconv: i32,
    pub usermap_via_chown: bool,
    pub groupmap_via_chown: bool,
    pub outbuf_mode: Option<Bytes>,
    pub bwlimit_arg: Option<Bytes>,
    pub max_size_arg: Option<Bytes>,
    pub min_size_arg: Option<Bytes>,
    pub bind_address: Option<Bytes>,
    pub version_opt_cnt: i32,
    pub err_buf: Bytes,
    pub long_options: Vec<PoptOpt>,
    pub info_words: Vec<OutputWord>,
    pub debug_words: Vec<OutputWord>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            make_backups: 0,
            whole_file: -1,
            append_mode: 0,
            keep_dirlinks: 0,
            copy_dirlinks: 0,
            copy_links: 0,
            copy_devices: 0,
            write_devices: 0,
            preserve_links: 0,
            preserve_hard_links: 0,
            preserve_acls: 0,
            preserve_xattrs: 0,
            preserve_perms: 0,
            preserve_executability: 0,
            preserve_devices: 0,
            preserve_specials: 0,
            drop_devices: 0,
            confine_root: None,
            confine_rootlen: 0,
            preserve_uid: 0,
            preserve_gid: 0,
            preserve_mtimes: 0,
            preserve_atimes: 0,
            preserve_crtimes: 0,
            omit_dir_times: 0,
            omit_link_times: 0,
            trust_sender: 0,
            update_only: 0,
            open_noatime: 0,
            cvs_exclude: 0,
            dry_run: 0,
            do_xfers: 1,
            do_fsync: 0,
            ignore_times: 0,
            delete_mode: 0,
            delete_during: 0,
            delete_before: 0,
            delete_after: 0,
            delete_excluded: 0,
            remove_source_files: 0,
            one_file_system: 0,
            sparse_files: 0,
            preallocate_files: 0,
            do_compression: 0,
            do_compression_level: CLVL_NOT_SPECIFIED,
            do_compression_threads: 0,
            am_root: 0,
            am_server: 0,
            am_sender: 0,
            am_starting_up: 1,
            relative_paths: -1,
            implied_dirs: 1,
            missing_args: 0,
            numeric_ids: 0,
            msgs2stderr: 2,
            saw_stderr_opt: 0,
            allow_8bit_chars: 0,
            force_delete: 0,
            io_timeout: 0,
            prune_empty_dirs: 0,
            use_qsort: 0,
            files_from: None,
            filesfrom_fd: -1,
            filesfrom_host: None,
            eol_nulls: 0,
            protect_args: -1,
            old_style_args: -1,
            human_readable: 1,
            recurse: 0,
            mkpath_dest_arg: 0,
            allow_inc_recurse: 1,
            xfer_dirs: -1,
            am_daemon: 0,
            am_chrooted: 0,
            connect_timeout: 0,
            keep_partial: 0,
            safe_symlinks: 0,
            copy_unsafe_links: 0,
            insecure_links: 0,
            munge_symlinks: 0,
            use_secure_symlinks: 0,
            size_only: 0,
            daemon_bwlimit: 0,
            bwlimit: 0,
            fuzzy_basis: 0,
            ignore_existing: 0,
            ignore_non_existing: 0,
            need_messages_from_generator: 0,
            max_delete: i32::MIN,
            max_size: -1,
            min_size: -1,
            ignore_errors: 0,
            modify_window: 0,
            blocking_io: -1,
            checksum_seed: 0,
            inplace: 0,
            delay_updates: 0,
            delay_symlinks: 0,
            block_size: 0,
            stop_at_utime: 0,
            skip_compress: None,
            copy_as: None,
            dparam_list: Vec::new(),
            default_af_hint: 0,
            no_detach: 0,
            write_batch: 0,
            read_batch: 0,
            backup_dir_len: 0,
            backup_suffix_len: 0,
            backup_dir_remainder: 0,
            backup_suffix: None,
            tmpdir: None,
            partial_dir: None,
            partial_dir_is_tmp: false,
            basis_dir: Vec::new(),
            config_file: None,
            shell_cmd: None,
            logfile_name: None,
            logfile_format: None,
            stdout_format: None,
            password_file: None,
            early_input_file: None,
            rsync_path: RSYNC_PATH.as_bytes().to_vec(),
            backup_dir: None,
            backup_dir_buf: Vec::new(),
            sockopts: None,
            usermap: None,
            groupmap: None,
            rsync_port: 0,
            alt_dest_type: 0,
            max_alloc_arg: None,
            remote_options: Vec::new(),
            checksum_choice: None,
            compress_choice: None,
            quiet: 0,
            output_motd: 1,
            log_before_transfer: 0,
            stdout_format_has_i: 0,
            stdout_format_has_o_or_i: 0,
            logfile_format_has_i: 0,
            logfile_format_has_o_or_i: 0,
            always_checksum: 0,
            list_only: 0,
            batch_name: None,
            need_unsorted_flist: 0,
            iconv_opt: None,
            chmod_modes: None,
            info_levels: [0; COUNT_INFO],
            debug_levels: [0; COUNT_DEBUG],
            verbose: 0,
            do_stats: 0,
            do_progress: 0,
            daemon_opt: 0,
            f_option_cnt: 0,
            modify_window_set: false,
            itemize_changes: 0,
            refused_delete: 0,
            refused_archive_part: 0,
            refused_compress: 0,
            refused_partial: 0,
            refused_progress: 0,
            refused_delete_before: 0,
            refused_delete_during: 0,
            refused_inplace: 0,
            refused_no_iconv: 0,
            usermap_via_chown: false,
            groupmap_via_chown: false,
            outbuf_mode: None,
            bwlimit_arg: None,
            max_size_arg: None,
            min_size_arg: None,
            bind_address: None,
            version_opt_cnt: 0,
            err_buf: Vec::new(),
            long_options: crate::opttable::long_options(),
            info_words: info_words_init(),
            debug_words: debug_words_init(),
        }
    }
}

/// A popt alias from /etc/popt or ~/.popt ("rsync alias --name args...").
#[derive(Clone)]
struct Alias {
    long: Option<Bytes>,
    short: u8,
    argv: Vec<Bytes>,
}

struct OptStack {
    argv: Vec<Bytes>,
    next: usize,
    next_char_arg: Option<Bytes>,
    stripped: Vec<bool>,
    alias: Option<usize>,
}

/// The parsing state of one poptGetContext().
struct PoptCtx {
    os: Vec<OptStack>,
    leftovers: Vec<Bytes>,
    rest_leftover: bool,
    next_arg: Option<Bytes>,
    aliases: Vec<Alias>,
    daemon_table: bool,
    bad_option: Bytes,
}

impl PoptCtx {
    fn new(argv: &[Bytes], daemon_table: bool) -> Self {
        // popt skips argv[0].
        let a: Vec<Bytes> = argv.to_vec();
        let n = a.len();
        PoptCtx {
            os: vec![OptStack { argv: a, next: 1, next_char_arg: None, stripped: vec![false; n], alias: None }],
            leftovers: Vec::new(),
            rest_leftover: false,
            next_arg: None,
            aliases: Vec::new(),
            daemon_table,
            bad_option: Vec::new(),
        }
    }

    fn top(&mut self) -> &mut OptStack {
        self.os.last_mut().unwrap()
    }
}

fn long_matches(opt: &str, name: &[u8]) -> bool {
    opt.as_bytes() == name
}

/// popt's "!#:+" substitution of the next non-option arg.
fn expand_next_arg(ctx: &mut PoptCtx, s: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    let mut a: Option<Bytes> = None;
    while i < s.len() {
        if s[i] == b'!' && s[i + 1..].starts_with(b"#:+") {
            if a.is_none() {
                a = find_next_arg(ctx);
            }
            if let Some(ref x) = a {
                out.extend_from_slice(x);
                i += 4;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn find_next_arg(ctx: &mut PoptCtx) -> Option<Bytes> {
    let mut lvl = ctx.os.len() - 1;
    loop {
        {
            let os = &mut ctx.os[lvl];
            for i in os.next..os.argv.len() {
                if os.stripped[i] || os.argv[i].first() == Some(&b'-') {
                    continue;
                }
                os.stripped[i] = true;
                return Some(os.argv[i].clone());
            }
        }
        if lvl == 0 {
            return None;
        }
        lvl -= 1;
    }
}

fn parse_argv_string(s: &[u8]) -> Option<Vec<Bytes>> {
    let mut argv: Vec<Bytes> = Vec::new();
    let mut cur: Bytes = Vec::new();
    let mut quote: u8 = 0;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if quote == c && quote != 0 {
            quote = 0;
        } else if quote != 0 {
            if c == b'\\' {
                i += 1;
                if i >= s.len() {
                    return None;
                }
                if s[i] != quote {
                    cur.push(b'\\');
                }
            }
            cur.push(s[i]);
        } else if c.is_ascii_whitespace() {
            if !cur.is_empty() {
                argv.push(std::mem::take(&mut cur));
            }
        } else {
            match c {
                b'"' | b'\'' => quote = c,
                b'\\' => {
                    i += 1;
                    if i >= s.len() {
                        return None;
                    }
                    cur.push(s[i]);
                }
                _ => cur.push(c),
            }
        }
        i += 1;
    }
    if quote != 0 {
        return None;
    }
    if !cur.is_empty() {
        argv.push(cur);
    }
    Some(argv)
}

fn read_popt_config(path: &str, aliases: &mut Vec<Alias>) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(_) => return,
    };
    // Join backslash-continued lines.
    let mut lines: Vec<Bytes> = Vec::new();
    let mut cur: Bytes = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let c = data[i];
        if c == b'\n' {
            lines.push(std::mem::take(&mut cur));
        } else if c == b'\\' {
            cur.push(c);
            i += 1;
            if i < data.len() && data[i] != b'\n' {
                cur.push(data[i]);
            }
        } else {
            cur.push(c);
        }
        i += 1;
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    for line in lines {
        let mut s: &[u8] = &line;
        while s.first().map_or(false, |c| c.is_ascii_whitespace()) {
            s = &s[1..];
        }
        if s.is_empty() || s[0] == b'#' {
            continue;
        }
        let mut words = s.splitn(2, |c| c.is_ascii_whitespace());
        let app = words.next().unwrap_or(b"");
        let rest = words.next().unwrap_or(b"");
        if app != b"rsync" {
            continue;
        }
        let rest: &[u8] = {
            let mut r = rest;
            while r.first().map_or(false, |c| c.is_ascii_whitespace()) {
                r = &r[1..];
            }
            r
        };
        let mut w2 = rest.splitn(2, |c| c.is_ascii_whitespace());
        let etype = w2.next().unwrap_or(b"");
        let mut rest = w2.next().unwrap_or(b"");
        while rest.first().map_or(false, |c| c.is_ascii_whitespace()) {
            rest = &rest[1..];
        }
        let mut w3 = rest.splitn(2, |c| c.is_ascii_whitespace());
        let opt = w3.next().unwrap_or(b"");
        let mut se = w3.next().unwrap_or(b"");
        while se.first().map_or(false, |c| c.is_ascii_whitespace()) {
            se = &se[1..];
        }
        if opt.is_empty() || se.is_empty() {
            continue;
        }
        if etype != b"alias" {
            continue;
        }
        let (long, short) = if opt.starts_with(b"--") {
            (Some(opt[2..].to_vec()), 0u8)
        } else if opt.len() == 2 && opt[0] == b'-' {
            (None, opt[1])
        } else {
            continue;
        };
        let argv = match parse_argv_string(se) {
            Some(a) => a,
            None => continue,
        };
        let argv: Vec<Bytes> = argv
            .into_iter()
            .filter(|a| !a.starts_with(b"--POPTdesc=") && !a.starts_with(b"--POPTargs="))
            .collect();
        aliases.push(Alias { long, short, argv });
    }
}

fn is_digit_at(s: &[u8], i: usize) -> bool {
    i < s.len() && s[i].is_ascii_digit()
}

pub fn log_format_has(format: Option<&[u8]>, esc: u8) -> bool {
    let f = match format {
        Some(f) => f,
        None => return false,
    };
    let mut i = 0;
    while let Some(off) = f[i..].iter().position(|&c| c == b'%') {
        i += off + 1;
        while i < f.len() && f[i] == b'\'' {
            i += 1;
        }
        let mut width = 1;
        if i < f.len() && f[i] == b'-' {
            i += 1;
            width += 1;
        }
        while is_digit_at(f, i) && width < 32 - 8 {
            i += 1;
            width += 1;
        }
        while i < f.len() && f[i] == b'\'' {
            i += 1;
        }
        if i >= f.len() {
            break;
        }
        if f[i] == esc {
            return true;
        }
        if f[i] == b'%' {
            i += 1;
        }
    }
    false
}

/// parse_hostspec() returns (host, index of the path start) or None.
fn parse_hostspec(s: &[u8], port: Option<&mut i32>) -> Option<(Bytes, usize)> {
    let url = port.is_some();
    let mut port = port;
    let mut host_start = 0usize;
    let mut hostlen: usize = 0;
    let mut userlen = 0usize;
    let mut i = 0usize;
    loop {
        if i >= s.len() {
            if !url {
                return None;
            }
            if hostlen == 0 {
                hostlen = i - host_start;
            }
            break;
        }
        let c = s[i];
        if c == b':' || c == b'/' {
            if hostlen == 0 {
                hostlen = i - host_start;
            }
            i += 1;
            if c == b'/' {
                if !url {
                    return None;
                }
            } else if let Some(p) = port.as_deref_mut() {
                *p = atoi(&s[i..]);
                while i < s.len() && s[i].is_ascii_digit() {
                    i += 1;
                }
                if i < s.len() {
                    let cc = s[i];
                    i += 1;
                    if cc != b'/' {
                        return None;
                    }
                }
            }
            break;
        }
        if c == b'@' {
            userlen = i + 1;
            host_start = i + 1;
        } else if c == b'[' {
            if i != host_start {
                return None;
            }
            host_start += 1;
            while i < s.len() && s[i] != b']' && s[i] != b'/' {
                i += 1;
            }
            hostlen = i - host_start;
            let next = s.get(i + 1).copied().unwrap_or(0);
            if s.get(i) != Some(&b']') || (next != 0 && next != b'/' && next != b':') || hostlen == 0 {
                return None;
            }
        }
        i += 1;
    }
    let mut ret = Vec::new();
    if userlen != 0 {
        ret.extend_from_slice(&s[..userlen]);
    }
    ret.extend_from_slice(&s[host_start..host_start + hostlen]);
    Some((ret, i))
}

/// check_for_hostspec(): Some((host, path)) for HOST:PATH, HOST::PATH or rsync://HOST/PATH.
pub fn check_for_hostspec(s: &[u8], port: Option<&mut i32>) -> Option<(Bytes, Bytes)> {
    let mut port = port;
    if port.is_some() && s.len() >= URL_PREFIX.len() && s[..URL_PREFIX.len()].eq_ignore_ascii_case(URL_PREFIX.as_bytes()) {
        let rest = &s[URL_PREFIX.len()..];
        let mut p = 0i32;
        if let Some((h, pi)) = parse_hostspec(rest, Some(&mut p)) {
            let pp = port.as_deref_mut().unwrap();
            *pp = if p == 0 { -1 } else { p };
            return Some((h, rest[pi..].to_vec()));
        }
    }
    let (h, pi) = parse_hostspec(s, None)?;
    let path = &s[pi..];
    if path.first() == Some(&b':') {
        if let Some(p) = port.as_deref_mut() {
            if *p == 0 {
                *p = -1;
            }
        }
        return Some((h, path[1..].to_vec()));
    }
    if let Some(p) = port.as_deref_mut() {
        *p = 0;
    }
    Some((h, path.to_vec()))
}

const SHELL_CHARS: &[u8] = b"!#$&;|<>(){}\"'` \t\n\r\\";
const WILD_CHARS: &[u8] = b"*?[]";

/// How safe_arg() treats an arg: a filename (None), an option ("" or a name), or a
/// --remote-option arg (split when old).
#[derive(Clone, Copy, PartialEq)]
pub enum SafeArgKind<'a> {
    File,
    Opt(&'a str),
    SplitWhenOld,
}

impl Rs {
    #[inline]
    pub fn info_gte(&self, flag: usize, lvl: i16) -> bool {
        self.o.info_levels[flag] >= lvl
    }
    #[inline]
    pub fn info_eq(&self, flag: usize, lvl: i16) -> bool {
        self.o.info_levels[flag] == lvl
    }
    #[inline]
    pub fn debug_gte(&self, flag: usize, lvl: i16) -> bool {
        self.o.debug_levels[flag] >= lvl
    }

    fn dst_int(&mut self, d: Dst) -> Option<&mut i32> {
        let o = &mut self.o;
        Some(match d {
            Dst::Allow8bitChars => &mut o.allow_8bit_chars,
            Dst::AllowIncRecurse => &mut o.allow_inc_recurse,
            Dst::AlwaysChecksum => &mut o.always_checksum,
            Dst::AmRoot => &mut o.am_root,
            Dst::AmServer => &mut o.am_server,
            Dst::AppendMode => &mut o.append_mode,
            Dst::BlockingIo => &mut o.blocking_io,
            Dst::Bwlimit => &mut o.bwlimit,
            Dst::ChecksumSeed => &mut o.checksum_seed,
            Dst::ConnectTimeout => &mut o.connect_timeout,
            Dst::CopyDevices => &mut o.copy_devices,
            Dst::CopyDirlinks => &mut o.copy_dirlinks,
            Dst::CopyLinks => &mut o.copy_links,
            Dst::CopyUnsafeLinks => &mut o.copy_unsafe_links,
            Dst::CvsExclude => &mut o.cvs_exclude,
            Dst::DaemonBwlimit => &mut o.daemon_bwlimit,
            Dst::DaemonOpt => &mut o.daemon_opt,
            Dst::DefaultAfHint => &mut o.default_af_hint,
            Dst::DelaySymlinks => &mut o.delay_symlinks,
            Dst::DelayUpdates => &mut o.delay_updates,
            Dst::DeleteAfter => &mut o.delete_after,
            Dst::DeleteBefore => &mut o.delete_before,
            Dst::DeleteDuring => &mut o.delete_during,
            Dst::DeleteExcluded => &mut o.delete_excluded,
            Dst::DeleteMode => &mut o.delete_mode,
            Dst::DoCompressionLevel => &mut o.do_compression_level,
            Dst::DoCompressionThreads => &mut o.do_compression_threads,
            Dst::DoFsync => &mut o.do_fsync,
            Dst::DoProgress => &mut o.do_progress,
            Dst::DoStats => &mut o.do_stats,
            Dst::DropDevices => &mut o.drop_devices,
            Dst::DryRun => &mut o.dry_run,
            Dst::EolNulls => &mut o.eol_nulls,
            Dst::ForceDelete => &mut o.force_delete,
            Dst::FuzzyBasis => &mut o.fuzzy_basis,
            Dst::HumanReadable => &mut o.human_readable,
            Dst::IgnoreErrors => &mut o.ignore_errors,
            Dst::IgnoreExisting => &mut o.ignore_existing,
            Dst::IgnoreNonExisting => &mut o.ignore_non_existing,
            Dst::IgnoreTimes => &mut o.ignore_times,
            Dst::ImpliedDirs => &mut o.implied_dirs,
            Dst::Inplace => &mut o.inplace,
            Dst::InsecureLinks => &mut o.insecure_links,
            Dst::IoTimeout => &mut o.io_timeout,
            Dst::ItemizeChanges => &mut o.itemize_changes,
            Dst::KeepDirlinks => &mut o.keep_dirlinks,
            Dst::KeepPartial => &mut o.keep_partial,
            Dst::ListOnly => &mut o.list_only,
            Dst::MakeBackups => &mut o.make_backups,
            Dst::MaxDelete => &mut o.max_delete,
            Dst::MissingArgs => &mut o.missing_args,
            Dst::MkpathDestArg => &mut o.mkpath_dest_arg,
            Dst::ModifyWindow => &mut o.modify_window,
            Dst::Msgs2stderr => &mut o.msgs2stderr,
            Dst::MungeSymlinks => &mut o.munge_symlinks,
            Dst::NoDetach => &mut o.no_detach,
            Dst::NumericIds => &mut o.numeric_ids,
            Dst::OldStyleArgs => &mut o.old_style_args,
            Dst::OmitDirTimes => &mut o.omit_dir_times,
            Dst::OmitLinkTimes => &mut o.omit_link_times,
            Dst::OneFileSystem => &mut o.one_file_system,
            Dst::OpenNoatime => &mut o.open_noatime,
            Dst::OutputMotd => &mut o.output_motd,
            Dst::PreallocateFiles => &mut o.preallocate_files,
            Dst::PreserveAcls => &mut o.preserve_acls,
            Dst::PreserveAtimes => &mut o.preserve_atimes,
            Dst::PreserveCrtimes => &mut o.preserve_crtimes,
            Dst::PreserveDevices => &mut o.preserve_devices,
            Dst::PreserveExecutability => &mut o.preserve_executability,
            Dst::PreserveGid => &mut o.preserve_gid,
            Dst::PreserveHardLinks => &mut o.preserve_hard_links,
            Dst::PreserveLinks => &mut o.preserve_links,
            Dst::PreserveMtimes => &mut o.preserve_mtimes,
            Dst::PreservePerms => &mut o.preserve_perms,
            Dst::PreserveSpecials => &mut o.preserve_specials,
            Dst::PreserveUid => &mut o.preserve_uid,
            Dst::PreserveXattrs => &mut o.preserve_xattrs,
            Dst::ProtectArgs => &mut o.protect_args,
            Dst::ProtocolVersion => &mut self.protocol_version,
            Dst::PruneEmptyDirs => &mut o.prune_empty_dirs,
            Dst::Recurse => &mut o.recurse,
            Dst::RelativePaths => &mut o.relative_paths,
            Dst::RemoveSourceFiles => &mut o.remove_source_files,
            Dst::RsyncPort => &mut o.rsync_port,
            Dst::SafeSymlinks => &mut o.safe_symlinks,
            Dst::SizeOnly => &mut o.size_only,
            Dst::SparseFiles => &mut o.sparse_files,
            Dst::TrustSender => &mut o.trust_sender,
            Dst::UpdateOnly => &mut o.update_only,
            Dst::UseQsort => &mut o.use_qsort,
            Dst::Verbose => &mut o.verbose,
            Dst::WholeFile => &mut o.whole_file,
            Dst::WriteDevices => &mut o.write_devices,
            Dst::XferDirs => &mut o.xfer_dirs,
            _ => return None,
        })
    }

    fn dst_str(&mut self, d: Dst) -> Option<&mut Option<Bytes>> {
        let o = &mut self.o;
        Some(match d {
            Dst::BackupDir => &mut o.backup_dir,
            Dst::BackupSuffix => &mut o.backup_suffix,
            Dst::BatchName => &mut o.batch_name,
            Dst::BindAddress => &mut o.bind_address,
            Dst::BwlimitArg => &mut o.bwlimit_arg,
            Dst::ChecksumChoice => &mut o.checksum_choice,
            Dst::CompressChoice => &mut o.compress_choice,
            Dst::ConfigFile => &mut o.config_file,
            Dst::ConfineRoot => &mut o.confine_root,
            Dst::CopyAs => &mut o.copy_as,
            Dst::EarlyInputFile => &mut o.early_input_file,
            Dst::FilesFrom => &mut o.files_from,
            Dst::IconvOpt => &mut o.iconv_opt,
            Dst::LogfileFormat => &mut o.logfile_format,
            Dst::LogfileName => &mut o.logfile_name,
            Dst::MaxAllocArg => &mut o.max_alloc_arg,
            Dst::MaxSizeArg => &mut o.max_size_arg,
            Dst::MinSizeArg => &mut o.min_size_arg,
            Dst::OutbufMode => &mut o.outbuf_mode,
            Dst::PartialDir => &mut o.partial_dir,
            Dst::PasswordFile => &mut o.password_file,
            Dst::ShellCmd => &mut o.shell_cmd,
            Dst::SkipCompress => &mut o.skip_compress,
            Dst::Sockopts => &mut o.sockopts,
            Dst::StdoutFormat => &mut o.stdout_format,
            Dst::Tmpdir => &mut o.tmpdir,
            _ => return None,
        })
    }

    // ---- --info / --debug words ----

    fn words(&mut self, info: bool) -> (&mut Vec<OutputWord>, &mut [i16]) {
        if info {
            (&mut self.o.info_words, &mut self.o.info_levels[..])
        } else {
            (&mut self.o.debug_words, &mut self.o.debug_levels[..])
        }
    }

    fn make_output_option(&mut self, info: bool, levels: Option<&[i16]>, where_: u8) -> Option<String> {
        let prefix = if info { "--info=" } else { "--debug=" };
        let (words, lv) = if info { (&self.o.info_words, &self.o.info_levels[..]) } else { (&self.o.debug_words, &self.o.debug_levels[..]) };
        let levels: Vec<i16> = levels.map(|l| l.to_vec()).unwrap_or_else(|| lv.to_vec());
        let mut counts = [0i32; (MAX_OUT_LEVEL + 1) as usize];
        let mut skipped = 0;
        let mut len = 0usize;
        let mut max = 0;
        let mut lev: i32 = 0;
        for (j, w) in words.iter().enumerate() {
            if w.where_ & where_ == 0 {
                continue;
            }
            if w.priority == DEFAULT_PRIORITY {
                skipped += 1;
                continue;
            }
            len += if len != 0 { 1 } else { prefix.len() };
            len += w.name.len();
            len += if levels[j] == 1 { 0 } else { 1 };
            if w.priority == HELP_PRIORITY {
                continue;
            }
            let l = levels[j].clamp(0, MAX_OUT_LEVEL as i16) as usize;
            counts[l] += 1;
            if counts[l] > max {
                lev = l as i32;
                max = counts[l];
            }
        }
        if len == 0 {
            return None;
        }
        let mut buf = String::new();
        if skipped != 0 || max < 5 {
            lev = -1;
        } else if lev == 0 {
            buf = format!("{}NONE", prefix);
        } else if lev == 1 {
            buf = format!("{}ALL", prefix);
        } else {
            buf = format!("{}ALL{}", prefix, lev);
        }
        for (j, w) in words.iter().enumerate() {
            if w.priority == DEFAULT_PRIORITY || levels[j] as i32 == lev || w.where_ & where_ == 0 {
                continue;
            }
            if !buf.is_empty() {
                buf.push(',');
            } else {
                buf.push_str(prefix);
            }
            buf.push_str(w.name);
            if levels[j] != 1 {
                buf.push((b'0' + levels[j] as u8) as char);
            }
        }
        Some(buf)
    }

    /// parse_output_words(); returns Err for "help" (after the help) or an unknown word.
    fn parse_output_words(&mut self, info: bool, levels: Option<&mut [i16]>, s: &str, priority: u8) -> R<()> {
        let mut own_levels: Option<&mut [i16]> = levels;
        for part in s.split(',') {
            let pb = part.as_bytes();
            let mut len = pb.len();
            if len == 0 {
                continue;
            }
            if !pb[0].is_ascii_digit() {
                while len > 0 && pb[len - 1].is_ascii_digit() {
                    len -= 1;
                }
            }
            let mut lev: i32 = if is_digit_at(pb, len) { atoi(&pb[len..]) } else { 1 };
            if lev > MAX_OUT_LEVEL || lev < 0 {
                lev = MAX_OUT_LEVEL;
            }
            let name = &pb[..len];
            if len == 4 && name.eq_ignore_ascii_case(b"help") {
                self.output_item_help(info)?;
                bail!(0);
            }
            let mut len2 = len;
            if len == 4 && name.eq_ignore_ascii_case(b"none") {
                len2 = 0;
                lev = 0;
            } else if len == 3 && name.eq_ignore_ascii_case(b"all") {
                len2 = 0;
            }
            let mut found = false;
            let nwords = if info { self.o.info_words.len() } else { self.o.debug_words.len() };
            for j in 0..nwords {
                let (words, deflevels) = self.words(info);
                let wn = words[j].name.as_bytes();
                if len2 == 0 || (len2 == wn.len() && name.eq_ignore_ascii_case(wn)) {
                    if priority >= words[j].priority {
                        words[j].priority = priority;
                        match own_levels.as_deref_mut() {
                            Some(l) => l[j] = lev as i16,
                            None => deflevels[j] = lev as i16,
                        }
                    }
                    if len2 != 0 {
                        found = true;
                        break;
                    }
                }
            }
            if len2 != 0 && !found && self.o.am_server == 0 {
                let which = if info { "--info" } else { "--debug" };
                self.rprintf(FERROR, bfmt!("Unknown {} item: \"{}\"\n", which, Bs(name)));
                bail!(RERR_SYNTAX);
            }
        }
        Ok(())
    }

    fn output_item_help(&mut self, info: bool) -> R<()> {
        let verbosity = if info { &INFO_VERBOSITY } else { &DEBUG_VERBOSITY };
        let which = if info { "--info" } else { "--debug" };
        self.reset_output_levels();
        self.rprintf(FINFO, b"Use OPT or OPT1 for level 1 output, OPT2 for level 2, etc.; OPT0 silences.\n".to_vec());
        self.rprintf(FINFO, b"\n".to_vec());
        let words: Vec<(&str, &str)> = if info {
            self.o.info_words.iter().map(|w| (w.name, w.help)).collect()
        } else {
            self.o.debug_words.iter().map(|w| (w.name, w.help)).collect()
        };
        for (n, h) in &words {
            self.rprintf(FINFO, bfmt!("{:<10} {}\n", n, h));
        }
        self.rprintf(FINFO, b"\n".to_vec());
        self.rprintf(FINFO, bfmt!("{:<10} {}\n", "ALL", format!("Set all {} options (e.g. all{})", which, MAX_OUT_LEVEL)));
        self.rprintf(FINFO, bfmt!("{:<10} {}\n", "NONE", format!("Silence all {} options (same as all0)", which)));
        self.rprintf(FINFO, bfmt!("{:<10} {}\n", "HELP", "Output this help message"));
        self.rprintf(FINFO, b"\n".to_vec());
        self.rprintf(FINFO, b"Options added at each level of verbosity:\n".to_vec());
        for j in 0..=MAX_VERBOSITY as usize {
            if let Some(v) = verbosity[j] {
                self.parse_output_words(info, None, v, HELP_PRIORITY)?;
            }
            if let Some(opt) = self.make_output_option(info, None, W_CLI | W_SRV | W_SND | W_REC) {
                let rest = &opt[opt.find('=').unwrap() + 1..];
                self.rprintf(FINFO, bfmt!("{}) {}\n", j, rest));
            }
            self.reset_output_levels();
        }
        Ok(())
    }

    fn set_output_verbosity(&mut self, level: i32, priority: u8) -> R<()> {
        let level = level.min(MAX_VERBOSITY);
        for j in 0..=level.max(-1) {
            if j < 0 {
                break;
            }
            if let Some(v) = INFO_VERBOSITY[j as usize] {
                self.parse_output_words(true, None, v, priority)?;
            }
            if let Some(v) = DEBUG_VERBOSITY[j as usize] {
                self.parse_output_words(false, None, v, priority)?;
            }
        }
        Ok(())
    }

    pub fn limit_output_verbosity(&mut self, level: i32) {
        if level > MAX_VERBOSITY {
            return;
        }
        let mut il = [0i16; COUNT_INFO];
        let mut dl = [0i16; COUNT_DEBUG];
        for j in 0..=level {
            if j < 0 {
                break;
            }
            if let Some(v) = INFO_VERBOSITY[j as usize] {
                let _ = self.parse_output_words(true, Some(&mut il), v, LIMIT_PRIORITY);
            }
            if let Some(v) = DEBUG_VERBOSITY[j as usize] {
                let _ = self.parse_output_words(false, Some(&mut dl), v, LIMIT_PRIORITY);
            }
        }
        for j in 0..COUNT_INFO {
            if self.o.info_levels[j] > il[j] {
                self.o.info_levels[j] = il[j];
            }
        }
        for j in 0..COUNT_DEBUG {
            if self.o.debug_levels[j] > dl[j] {
                self.o.debug_levels[j] = dl[j];
            }
        }
    }

    pub fn reset_output_levels(&mut self) {
        self.o.info_levels = [0; COUNT_INFO];
        self.o.debug_levels = [0; COUNT_DEBUG];
        for w in self.o.info_words.iter_mut() {
            w.priority = DEFAULT_PRIORITY;
        }
        for w in self.o.debug_words.iter_mut() {
            w.priority = DEFAULT_PRIORITY;
        }
    }

    pub fn negate_output_levels(&mut self) {
        for l in self.o.info_levels.iter_mut() {
            *l = -*l;
        }
        for l in self.o.debug_levels.iter_mut() {
            *l = -*l;
        }
    }

    // ---- refuse options ----

    fn refuse_const_assign(op: &PoptOpt) -> Option<i32> {
        if op.dst == Dst::No {
            return None;
        }
        if op.arg == ArgInfo::Val {
            return Some(op.val);
        }
        if op.arg == ArgInfo::None && op.val == 0 {
            return Some(1);
        }
        None
    }

    fn same_refuse_action(a: &PoptOpt, b: &PoptOpt) -> bool {
        if let (Some(av), Some(bv)) = (Self::refuse_const_assign(a), Self::refuse_const_assign(b)) {
            return a.dst == b.dst && av == bv;
        }
        if a.arg != b.arg || a.val != b.val {
            return false;
        }
        if a.dst != Dst::No { a.dst == b.dst } else { b.dst == Dst::No && a.val != 0 }
    }

    fn parse_one_refuse_match(&mut self, negated: bool, r: &[u8]) {
        let mut r: Bytes = r.to_vec();
        let mut is_wild = r.iter().any(|&c| c == b'*' || c == b'?' || c == b'[');
        if r == b"a" || r == b"archive" {
            r = b"[ardlptgoD]".to_vec();
            is_wild = true;
        }
        let mut found = false;
        let mut matched: Option<usize> = None;
        let n = self.o.long_options.len();
        for i in 0..n {
            let op = &self.o.long_options[i];
            let short = [op.short];
            let hit = op.long.map_or(false, |l| crate::wildmatch::wildmatch(&r, l.as_bytes()))
                || (op.short != 0 && crate::wildmatch::wildmatch(&r, &short));
            if hit {
                let op = &mut self.o.long_options[i];
                if op.descrip[1] == b'*' {
                    op.descrip = if negated { *b"a*" } else { *b"r*" };
                } else if !is_wild {
                    op.descrip = if negated { *b"a=" } else { *b"r=" };
                }
                found = true;
                if !is_wild {
                    matched = Some(i);
                    break;
                }
            }
        }
        if let Some(m) = matched {
            let mop = self.o.long_options[m].clone();
            for i in 0..n {
                if i == m || !Self::same_refuse_action(&self.o.long_options[i], &mop) {
                    continue;
                }
                let op = &mut self.o.long_options[i];
                if op.descrip[1] == b'*' {
                    op.descrip = if negated { *b"a*" } else { *b"r*" };
                } else {
                    op.descrip = if negated { *b"a=" } else { *b"r=" };
                }
            }
        }
        if !found {
            self.rprintf(FLOG, bfmt!("No match for refuse-options string \"{}\"\n", Bs(&r)));
        }
    }

    fn set_refuse_options(&mut self) {
        let mut r: Bytes = if self.o.am_daemon != 0 { self.lp_refuse_options(self.module_id) } else { Vec::new() };
        if self.o.am_daemon == 0 {
            r.clear();
        }
        let am_daemon = self.o.am_daemon != 0;
        for op in self.o.long_options.iter_mut() {
            let ln = op.long.unwrap_or("");
            if !am_daemon
                || op.short == b'e'
                || op.short == b'0'
                || op.short == b's'
                || op.short == b'n'
                || matches!(
                    ln,
                    "iconv" | "no-iconv" | "checksum-seed" | "copy-devices" | "write-devices" | "log-format" | "sender" | "server"
                )
            {
                op.descrip = *b"a=";
            } else {
                op.descrip = *b"a*";
            }
        }
        if am_daemon {
            self.parse_one_refuse_match(false, b"copy-devices");
            self.parse_one_refuse_match(false, b"write-devices");
        }
        for tok in r.split(|&c| c == b' ').filter(|t| !t.is_empty()) {
            let negated = tok[0] == b'!';
            let t = if negated && tok.len() > 1 { &tok[1..] } else { tok };
            self.parse_one_refuse_match(negated, t);
        }
        if am_daemon {
            if self.lp_charset(self.module_id).is_empty() {
                self.parse_one_refuse_match(false, b"iconv");
            }
            self.parse_one_refuse_match(false, b"log-file*");
            self.parse_one_refuse_match(false, b"insecure-links");
        }
        self.parse_one_refuse_match(false, b"crtimes");
        let n = self.o.long_options.len();
        for i in 0..n {
            let refused = self.o.long_options[i].descrip[0] == b'r';
            self.o.long_options[i].descrip = *b"  ";
            if !refused {
                continue;
            }
            let op = &mut self.o.long_options[i];
            if op.arg == ArgInfo::Val {
                op.arg = ArgInfo::None;
            }
            op.val = i as i32 + OPT_REFUSED_BASE;
            let val = op.val;
            let short = op.short;
            let ln = op.long.unwrap_or("");
            match short {
                b'r' | b'd' | b'l' | b'p' | b't' | b'g' | b'o' | b'D' => self.o.refused_archive_part = val,
                b'z' => self.o.refused_compress = val,
                0 => match ln {
                    "delete" => self.o.refused_delete = val,
                    "delete-before" => self.o.refused_delete_before = val,
                    "delete-during" => self.o.refused_delete_during = val,
                    "partial" => self.o.refused_partial = val,
                    "progress" => self.o.refused_progress = val,
                    "inplace" => self.o.refused_inplace = val,
                    "no-iconv" => self.o.refused_no_iconv = val,
                    _ => {}
                },
                _ => {}
            }
        }
    }

    fn create_refuse_error(&mut self, which: i32) {
        let msg = if self.o.am_daemon != 0 {
            "The server is configured to refuse"
        } else if self.o.am_server != 0 {
            "The server does not support"
        } else {
            "This rsync does not support"
        };
        let op = &self.o.long_options[(which - OPT_REFUSED_BASE) as usize];
        let mut e = format!("{} --{}\n", msg, op.long.unwrap_or(""));
        if op.short != 0 {
            e.pop();
            e.push_str(&format!(" (-{})\n", op.short as char));
        }
        self.o.err_buf = e.into_bytes();
    }

    pub fn option_error(&mut self) {
        if self.o.err_buf.is_empty() {
            self.o.err_buf = b"Error parsing options: option may be supported on client but not on server?\n".to_vec();
        }
        let e = self.o.err_buf.clone();
        self.rprintf(FERROR, bfmt!("{}: {}", RSYNC_NAME, Bs(&e)));
        let _ = self.io_flush(MSG_FLUSH);
        self.msleep(20);
    }

    pub fn alt_dest_opt(&self, t: i32) -> &'static str {
        let t = if t == 0 { self.o.alt_dest_type } else { t };
        match t {
            COMPARE_DEST => "--compare-dest",
            COPY_DEST => "--copy-dest",
            LINK_DEST => "--link-dest",
            _ => "--compare-dest",
        }
    }

    /// parse_size_arg(): Ok(size) or Err(()) with err_buf set.
    fn parse_size_arg(&mut self, size_arg: &[u8], def_suf: u8, opt_name: &str, min_value: i64, max_value: i64, unlimited_0: bool) -> Result<i64, ()> {
        let size_arg_max: i64 = (usize::MAX / 2) as i64;
        let size_max = if max_value >= 0 { max_value } else { size_arg_max };
        let mut err = "invalid";
        let mut min_max: Option<&str> = None;
        let mut limit: i64 = -1;
        let mut i = 0usize;
        while is_digit_at(size_arg, i) {
            i += 1;
        }
        let dp = crate::util::decimal_point();
        if i < size_arg.len() && (size_arg[i] == b'.' || size_arg[i] == dp) {
            i += 1;
            while is_digit_at(size_arg, i) {
                i += 1;
            }
        }
        let suf = if i < size_arg.len() && size_arg[i] != b'+' && size_arg[i] != b'-' {
            let c = size_arg[i];
            i += 1;
            c
        } else {
            def_suf
        };
        let fail = |s: &mut Rs, err: &str, min_max: Option<&str>, limit: i64| -> Result<i64, ()> {
            let mut e = format!("--{}={} is {}", opt_name, String::from_utf8_lossy(size_arg), err);
            if let Some(mm) = min_max {
                if limit >= 0 {
                    let unl = if unlimited_0 && mm.as_bytes()[1] == b'i' { " or 0 for unlimited" } else { "" };
                    e.push_str(&format!(" ({}: {}{})", mm, crate::util::do_big_num(limit, 3, None), unl));
                }
            }
            e.push('\n');
            s.o.err_buf = e.into_bytes();
            Err(())
        };
        let reps = match suf {
            b'b' | b'B' => 0,
            b'k' | b'K' => 1,
            b'm' | b'M' => 2,
            b'g' | b'G' => 3,
            b't' | b'T' => 4,
            b'p' | b'P' => 5,
            _ => return fail(self, err, None, -1),
        };
        let mult: i64;
        if i < size_arg.len() && (size_arg[i] == b'b' || size_arg[i] == b'B') {
            mult = 1000;
            i += 1;
        } else if i >= size_arg.len() || size_arg[i] == b'+' || size_arg[i] == b'-' {
            mult = 1024;
        } else if strncasecmp_eq(&size_arg[i..], b"ib", 2) && size_arg.len() >= i + 2 {
            mult = 1024;
            i += 2;
        } else {
            return fail(self, err, None, -1);
        }
        let mut size: i64 = 1;
        for _ in 0..reps {
            if size > size_max / mult {
                return fail(self, "too large", Some("max"), max_value);
            }
            size *= mult;
        }
        let num_end = size_arg
            .iter()
            .position(|&c| !(c.is_ascii_digit() || c == b'.' || c == dp))
            .unwrap_or(size_arg.len());
        let numtxt = String::from_utf8_lossy(&size_arg[..num_end]).replace(dp as char, ".");
        let dsize: f64 = numtxt.parse::<f64>().unwrap_or(0.0);
        if dsize < 0.0 || dsize > size_max as f64 / size as f64 || (max_value < 0 && dsize >= size_max as f64 / size as f64) {
            return fail(self, "too large", Some("max"), max_value);
        }
        size = (dsize * size as f64) as i64;
        if i < size_arg.len() && (size_arg[i] == b'+' || size_arg[i] == b'-') && size_arg.get(i + 1) == Some(&b'1') && i != 0 {
            if size_arg[i] == b'+' {
                if size == size_max {
                    return fail(self, "too large", Some("max"), max_value);
                }
                size += 1;
            } else {
                size -= 1;
            }
            i += 2;
        }
        if i < size_arg.len() {
            return fail(self, err, None, -1);
        }
        if size < 0 || (max_value >= 0 && size > max_value) {
            err = "too large";
            min_max = Some("max");
            limit = max_value;
            return fail(self, err, min_max, limit);
        }
        if size < min_value && (!unlimited_0 || size != 0) {
            return fail(self, "too small", Some("min"), min_value);
        }
        Ok(size)
    }

    fn parse_time(&self, arg: &[u8]) -> i64 {
        let now = crate::io::now();
        let mut today: libc::tm = unsafe { std::mem::zeroed() };
        let nt = now as libc::time_t;
        unsafe { libc::localtime_r(&nt, &mut today) };
        let mut t: libc::tm = unsafe { std::mem::zeroed() };
        t.tm_year = -1;
        t.tm_mon = -1;
        t.tm_mday = -1;
        t.tm_hour = -1;
        t.tm_min = -1;
        t.tm_isdst = -1;
        let mut cp = 0usize;
        let at = |i: usize| -> u8 { if i < arg.len() { arg[i] } else { 0 } };
        let mut in_date: i32;
        if at(0) == b'T' || at(0) == b't' || at(0) == b':' {
            in_date = if at(0) == b':' { 0 } else { -1 };
            cp += 1;
        } else {
            in_date = 1;
        }
        loop {
            if !at(cp).is_ascii_digit() {
                return -1;
            }
            let mut n: i32 = 0;
            loop {
                n = n.wrapping_mul(10).wrapping_add((at(cp) - b'0') as i32);
                cp += 1;
                if !at(cp).is_ascii_digit() {
                    break;
                }
            }
            if at(cp) == b':' {
                in_date = 0;
            }
            if in_date > 0 {
                if t.tm_year != -1 {
                    return -1;
                }
                t.tm_year = t.tm_mon;
                t.tm_mon = t.tm_mday;
                t.tm_mday = n;
                if at(cp) == 0 {
                    break;
                }
                if at(cp) == b'T' || at(cp) == b't' {
                    if at(cp + 1) == 0 {
                        break;
                    }
                    in_date = -1;
                } else if at(cp) != b'-' && at(cp) != b'/' {
                    return -1;
                }
                cp += 1;
                continue;
            }
            if t.tm_hour != -1 {
                return -1;
            }
            t.tm_hour = t.tm_min;
            t.tm_min = n;
            if at(cp) == 0 {
                if in_date < 0 {
                    return -1;
                }
                break;
            }
            if at(cp) != b':' {
                return -1;
            }
            in_date = 0;
            cp += 1;
        }
        in_date = 0;
        if t.tm_year < 0 {
            t.tm_year = today.tm_year;
            in_date = 1;
        } else if t.tm_year < 100 {
            while t.tm_year < today.tm_year {
                t.tm_year += 100;
            }
        } else {
            t.tm_year -= 1900;
        }
        if t.tm_mon < 0 {
            t.tm_mon = today.tm_mon;
            in_date = 2;
        } else {
            t.tm_mon -= 1;
        }
        if t.tm_mday < 0 {
            t.tm_mday = today.tm_mday;
            in_date = 3;
        }
        let mut n: i64 = 0;
        if t.tm_min < 0 {
            t.tm_hour = 0;
            t.tm_min = 0;
        } else if t.tm_hour < 0 {
            if in_date != 3 {
                return -1;
            }
            in_date = 0;
            t.tm_hour = today.tm_hour;
            n = 60 * 60;
        }
        let mut old_mday = t.tm_mday;
        if t.tm_hour > 23 || t.tm_min > 59 || t.tm_mon < 0 || t.tm_mon >= 12 || t.tm_mday < 1 || t.tm_mday > 31 {
            return -1;
        }
        let mut val = unsafe { libc::mktime(&mut t) } as i64;
        if val == -1 {
            return -1;
        }
        while in_date != 0 && (val <= now || t.tm_mday < old_mday) {
            match in_date {
                3 => {
                    t.tm_mday += 1;
                    old_mday = t.tm_mday;
                }
                2 => {
                    if t.tm_mday < old_mday {
                        t.tm_mday = old_mday;
                    } else {
                        t.tm_mon += 1;
                        if t.tm_mon == 12 {
                            t.tm_mon = 0;
                            t.tm_year += 1;
                        }
                    }
                }
                1 => {
                    if t.tm_mday < old_mday {
                        if t.tm_mon != 2 || old_mday != 29 {
                            return -1;
                        }
                        t.tm_mon = 1;
                        t.tm_mday = 29;
                    }
                    t.tm_year += 1;
                }
                _ => {}
            }
            val = unsafe { libc::mktime(&mut t) } as i64;
            if val == -1 {
                if in_date != 3 || t.tm_mday <= 28 {
                    return -1;
                }
                t.tm_mday = 1;
                old_mday = 1;
                in_date = 2;
            }
        }
        if n != 0 {
            while val <= now {
                val += n;
            }
        }
        val
    }

    // ---- the popt engine ----

    fn find_option(&self, table: &[PoptOpt], long: Option<&[u8]>, short: u8) -> Option<usize> {
        for (i, op) in table.iter().enumerate() {
            if let (Some(l), Some(ol)) = (long, op.long) {
                if long_matches(ol, l) {
                    return Some(i);
                }
            } else if short != 0 && short == op.short {
                return Some(i);
            }
        }
        None
    }

    fn handle_alias(ctx: &mut PoptCtx, long: Option<&[u8]>, short: u8, next_arg: Option<&[u8]>) -> Result<bool, i32> {
        if ctx.aliases.is_empty() {
            return Ok(false);
        }
        if let Some(ci) = ctx.top().alias {
            let a = &ctx.aliases[ci];
            if let Some(l) = long {
                if a.long.as_deref() == Some(l) {
                    return Ok(false);
                }
            } else if short != 0 && short == a.short {
                return Ok(false);
            }
        }
        let mut found = None;
        for i in (0..ctx.aliases.len()).rev() {
            let a = &ctx.aliases[i];
            if let Some(l) = long {
                if a.long.as_deref() == Some(l) {
                    found = Some(i);
                    break;
                }
            } else if short == a.short && short != 0 {
                found = Some(i);
                break;
            }
        }
        let i = match found {
            Some(i) => i,
            None => return Ok(false),
        };
        if ctx.os.len() == 8 {
            return Err(POPT_ERROR_OPTSTOODEEP);
        }
        if long.is_none() {
            if let Some(n) = next_arg {
                if !n.is_empty() {
                    ctx.top().next_char_arg = Some(n.to_vec());
                }
            }
        }
        let mut av = ctx.aliases[i].argv.clone();
        if long.is_some() {
            if let Some(n) = next_arg {
                if !n.is_empty() {
                    av.push(n.to_vec());
                }
            }
        }
        let n = av.len();
        ctx.os.push(OptStack { argv: av, next: 0, next_char_arg: None, stripped: vec![false; n], alias: Some(i) });
        Ok(true)
    }

    /// poptGetNextOpt(): Ok(-1) at the end, Ok(val) for an option to handle, Err(code).
    fn popt_next(&mut self, ctx: &mut PoptCtx) -> Result<i32, i32> {
        loop {
            while ctx.top().next_char_arg.is_none() && ctx.top().next == ctx.top().argv.len() && ctx.os.len() > 1 {
                ctx.os.pop();
            }
            if ctx.top().next_char_arg.is_none() && ctx.top().next == ctx.top().argv.len() {
                return Ok(-1);
            }
            let mut long_arg: Option<Bytes> = None;
            let mut opt_idx: Option<usize> = None;
            let table: Vec<PoptOpt> = if ctx.daemon_table {
                crate::opttable::long_daemon_options()
            } else {
                self.o.long_options.clone()
            };
            if ctx.top().next_char_arg.is_none() {
                let top = ctx.top();
                if top.stripped.get(top.next).copied().unwrap_or(false) {
                    top.next += 1;
                    continue;
                }
                let orig = top.argv[top.next].clone();
                top.next += 1;
                if ctx.os.len() == 1 {
                    ctx.bad_option = orig.clone();
                } else {
                    ctx.bad_option = ctx.os[0].argv[ctx.os[0].next - 1].clone();
                }
                if ctx.rest_leftover || orig.first() != Some(&b'-') || orig.len() == 1 {
                    ctx.leftovers.push(orig);
                    continue;
                }
                if orig.len() == 2 && orig[1] == b'-' {
                    ctx.rest_leftover = true;
                    continue;
                }
                let mut os = &orig[1..];
                let onedash;
                if os.first() == Some(&b'-') {
                    os = &os[1..];
                    onedash = false;
                } else {
                    onedash = true;
                }
                let eq = os.iter().position(|&c| c == b'=');
                let name = &os[..eq.unwrap_or(os.len())];
                let la = eq.map(|e| os[e + 1..].to_vec());
                match Self::handle_alias(ctx, Some(name), 0, la.as_deref()) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => return Err(e),
                }
                long_arg = la;
                if !onedash {
                    opt_idx = self.find_option(&table, Some(name), 0);
                    if opt_idx.is_none() {
                        return Err(POPT_ERROR_BADOPT);
                    }
                } else {
                    // A single dash: no rsync option is ONEDASH, so these are short options.
                    ctx.top().next_char_arg = Some(orig[1..].to_vec());
                    long_arg = None;
                }
            }
            if let Some(nca) = ctx.top().next_char_arg.take() {
                let c = nca[0];
                let rest = nca[1..].to_vec();
                match Self::handle_alias(ctx, None, c, Some(&rest)) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => return Err(e),
                }
                opt_idx = self.find_option(&table, None, c);
                if opt_idx.is_none() {
                    return Err(POPT_ERROR_BADOPT);
                }
                if !rest.is_empty() {
                    ctx.top().next_char_arg = Some(rest);
                }
            }
            let oi = opt_idx.ok_or(POPT_ERROR_BADOPT)?;
            let opt = table[oi].clone();
            match opt.arg {
                ArgInfo::None | ArgInfo::Val | ArgInfo::BitSet => {
                    if long_arg.is_some() || ctx.top().next_char_arg.as_ref().map_or(false, |n| n.first() == Some(&b'=')) {
                        return Err(POPT_ERROR_UNWANTEDARG);
                    }
                    if opt.dst != Dst::No {
                        let v = if opt.arg == ArgInfo::None { 1 } else { opt.val };
                        if let Some(p) = self.dst_int(opt.dst) {
                            if opt.arg == ArgInfo::BitSet {
                                *p |= v;
                            } else {
                                *p = v;
                            }
                        }
                    }
                }
                ArgInfo::Int | ArgInfo::Str => {
                    ctx.next_arg = None;
                    let argv: Bytes;
                    if let Some(la) = long_arg.take() {
                        argv = expand_next_arg(ctx, &la);
                    } else if let Some(nca) = ctx.top().next_char_arg.take() {
                        let s = if nca.first() == Some(&b'=') { &nca[1..] } else { &nca[..] };
                        let s = s.to_vec();
                        argv = expand_next_arg(ctx, &s);
                    } else {
                        while ctx.top().next == ctx.top().argv.len() && ctx.os.len() > 1 {
                            ctx.os.pop();
                        }
                        if ctx.top().next == ctx.top().argv.len() {
                            return Err(POPT_ERROR_NOARG);
                        }
                        let top = ctx.top();
                        let a = top.argv[top.next].clone();
                        top.next += 1;
                        argv = expand_next_arg(ctx, &a);
                    }
                    ctx.next_arg = Some(argv.clone());
                    if opt.dst != Dst::No {
                        if opt.arg == ArgInfo::Str {
                            if opt.dst == Dst::RsyncPath {
                                // A plain char* with a default (RSYNC_PATH), not an Option.
                                self.o.rsync_path = argv;
                            } else if let Some(p) = self.dst_str(opt.dst) {
                                *p = Some(argv);
                            }
                        } else {
                            let s = String::from_utf8_lossy(&argv).to_string();
                            let v = parse_c_ll(&s).ok_or(POPT_ERROR_BADNUMBER)?;
                            if v < i32::MIN as i64 || v > i32::MAX as i64 {
                                return Err(POPT_ERROR_OVERFLOW);
                            }
                            if let Some(p) = self.dst_int(opt.dst) {
                                *p = v as i32;
                            }
                        }
                    }
                }
            }
            if opt.val != 0 && opt.arg != ArgInfo::Val && opt.arg != ArgInfo::BitSet {
                return Ok(opt.val);
            }
        }
    }

    fn popt_context(&mut self, argv: &[Bytes], daemon_table: bool, read_config: bool) -> PoptCtx {
        let mut ctx = PoptCtx::new(argv, daemon_table);
        if read_config {
            read_popt_config("/etc/popt", &mut ctx.aliases);
            if let Ok(rd) = std::fs::read_dir("/etc/popt.d") {
                let mut names: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
                names.sort();
                for n in names {
                    if let Some(s) = n.to_str() {
                        if s.ends_with('~') || s.ends_with(".rpmnew") || s.ends_with(".rpmsave") || s.ends_with(".swp") {
                            continue;
                        }
                        read_popt_config(s, &mut ctx.aliases);
                    }
                }
            }
            if let Ok(home) = std::env::var("HOME") {
                read_popt_config(&format!("{}/.popt", home), &mut ctx.aliases);
            }
            // popt_unalias() for --daemon and --server.
            for o in ["daemon", "server"] {
                ctx.aliases.push(Alias { long: Some(o.as_bytes().to_vec()), short: 0, argv: vec![format!("--{}", o).into_bytes()] });
            }
        }
        ctx
    }

    fn popt_bad(&self, ctx: &PoptCtx, e: i32) -> Bytes {
        let mut b = ctx.bad_option.clone();
        if e == POPT_ERROR_BADOPT && b.is_empty() {
            b = b"(none)".to_vec();
        }
        b
    }

    /// parse_arguments(): Ok(Some(args)) when the options are fine, Ok(None) on an option
    /// error (err_buf set).  Exits (help, --version) come back as Err.
    pub fn parse_arguments(&mut self, argv_in: &[Bytes]) -> R<Option<Vec<Bytes>>> {
        if argv_in.is_empty() {
            self.o.err_buf = b"argc is zero!\n".to_vec();
            return Ok(None);
        }
        let orig_protect_args = self.o.protect_args;
        self.set_refuse_options();
        if self.o.am_daemon == 0 && self.o.protect_args <= 0 {
            if let Some(a) = std::env::var_os("RSYNC_ICONV") {
                use std::os::unix::ffi::OsStrExt;
                if !a.is_empty() {
                    self.o.iconv_opt = Some(a.as_bytes().to_vec());
                }
            }
        }
        let read_cfg = self.o.am_server == 0;
        let mut ctx = self.popt_context(argv_in, false, read_cfg);
        loop {
            let opt = match self.popt_next(&mut ctx) {
                Ok(-1) => break,
                Ok(v) => v,
                Err(e) => {
                    let pre = if self.o.am_server != 0 { "on remote machine: " } else { "" };
                    let bad = self.popt_bad(&ctx, e);
                    self.o.err_buf = bfmt!("{}{}: {}\n", pre, Bs(&bad), popt_strerror(e));
                    return Ok(None);
                }
            };
            match opt {
                v if v == b'V' as i32 => self.o.version_opt_cnt += 1,
                OPT_SERVER => {
                    if self.o.am_server == 0 {
                        ctx = self.popt_context(argv_in, false, false);
                        self.o.am_server = 1;
                    }
                    self.o.iconv_opt = None;
                }
                OPT_SENDER => {
                    if self.o.am_server == 0 {
                        self.usage(FERROR);
                        bail!(RERR_SYNTAX);
                    }
                    self.o.am_sender = 1;
                }
                OPT_DAEMON => return self.parse_daemon_arguments(argv_in),
                OPT_MODIFY_WINDOW => self.o.modify_window_set = true,
                OPT_FILTER | OPT_EXCLUDE | OPT_INCLUDE => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    let (tmpl, flags) = match opt {
                        OPT_FILTER => (0, 0),
                        OPT_EXCLUDE => (0, XFLG_OLD_PREFIXES),
                        _ => (FILTRULE_INCLUDE, XFLG_OLD_PREFIXES),
                    };
                    let t = self.rule_template(tmpl);
                    self.parse_filter_str_main(&arg, t, flags)?;
                }
                OPT_EXCLUDE_FROM | OPT_INCLUDE_FROM => {
                    let mut arg = ctx.next_arg.take().unwrap_or_default();
                    if self.sanitize_paths {
                        arg = self.sanitize_path(&arg, None, 0, SP_DEFAULT).unwrap_or_default();
                    }
                    if self.daemon_filter_list_active() {
                        let rej = if arg.is_empty() {
                            true
                        } else {
                            let dir: Bytes = if arg[0] == b'/' { arg[self.module_dirlen.min(arg.len())..].to_vec() } else { arg.clone() };
                            let dir = crate::util::clean_fname(&dir, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or_default();
                            self.check_daemon_filter(FLOG, &dir, false) < 0
                        };
                        if rej {
                            self.o.err_buf = b"Your options have been rejected by the server.\n".to_vec();
                            return Ok(None);
                        }
                    }
                    let t = self.rule_template(if opt == OPT_INCLUDE_FROM { FILTRULE_INCLUDE } else { 0 });
                    self.parse_filter_file_main(&arg, t, XFLG_FATAL_ERRORS | XFLG_OLD_PREFIXES)?;
                }
                v if v == b'a' as i32 => {
                    if self.o.refused_archive_part != 0 {
                        let r = self.o.refused_archive_part;
                        self.create_refuse_error(r);
                        return Ok(None);
                    }
                    if self.o.recurse == 0 {
                        self.o.recurse = 1;
                    }
                    self.o.preserve_links = 1;
                    self.o.preserve_perms = 1;
                    self.o.preserve_mtimes = 1;
                    self.o.preserve_gid = 1;
                    self.o.preserve_uid = 1;
                    self.o.preserve_devices = 1;
                    self.o.preserve_specials = 1;
                }
                v if v == b'D' as i32 => {
                    self.o.preserve_devices = 1;
                    self.o.preserve_specials = 1;
                }
                OPT_NO_D => {
                    self.o.preserve_devices = 0;
                    self.o.preserve_specials = 0;
                }
                v if v == b'h' as i32 => self.o.human_readable += 1,
                v if v == b'H' as i32 => self.o.preserve_hard_links += 1,
                v if v == b'i' as i32 => self.o.itemize_changes += 1,
                v if v == b'U' as i32 => {
                    self.o.preserve_atimes += 1;
                    if self.o.preserve_atimes > 1 {
                        self.o.open_noatime = 1;
                    }
                }
                v if v == b'v' as i32 => self.o.verbose += 1,
                v if v == b'y' as i32 => self.o.fuzzy_basis += 1,
                v if v == b'q' as i32 => self.o.quiet += 1,
                OPT_NICE => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    if !self.niceness_parse(&arg) {
                        self.o.err_buf = bfmt!("Invalid argument passed to --nice ({})\n", Bs(&arg));
                        return Ok(None);
                    }
                }
                OPT_NO_NICE => self.niceness_reset(),
                v if v == b'x' as i32 => self.o.one_file_system += 1,
                v if v == b'F' as i32 => {
                    self.o.f_option_cnt += 1;
                    match self.o.f_option_cnt {
                        1 => {
                            let t = self.rule_template(0);
                            self.parse_filter_str_main(b": /.rsync-filter", t, 0)?;
                        }
                        2 => {
                            let t = self.rule_template(0);
                            self.parse_filter_str_main(b"- .rsync-filter", t, 0)?;
                        }
                        _ => {}
                    }
                }
                v if v == b'P' as i32 => {
                    if self.o.refused_partial != 0 || self.o.refused_progress != 0 {
                        let r = if self.o.refused_partial != 0 { self.o.refused_partial } else { self.o.refused_progress };
                        self.create_refuse_error(r);
                        return Ok(None);
                    }
                    self.o.do_progress = 1;
                    self.o.keep_partial = 1;
                }
                v if v == b'z' as i32 => self.o.do_compression += 1,
                OPT_OLD_COMPRESS => self.o.compress_choice = Some(b"zlib".to_vec()),
                OPT_NEW_COMPRESS => self.o.compress_choice = Some(b"zlibx".to_vec()),
                OPT_NO_COMPRESS => {
                    self.o.do_compression = 0;
                    self.o.compress_choice = None;
                }
                OPT_OLD_ARGS => {
                    if self.o.old_style_args <= 0 {
                        self.o.old_style_args = 1;
                    } else {
                        self.o.old_style_args += 1;
                    }
                }
                v if v == b'M' as i32 => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    if arg.first() != Some(&b'-') {
                        self.o.err_buf = bfmt!("Remote option must start with a dash: {}\n", Bs(&arg));
                        return Ok(None);
                    }
                    self.o.remote_options.push(arg);
                }
                OPT_WRITE_BATCH => self.o.write_batch = 1,
                OPT_ONLY_WRITE_BATCH => self.o.write_batch = -1,
                OPT_READ_BATCH => self.o.read_batch = 1,
                OPT_NO_ICONV => self.o.iconv_opt = None,
                OPT_BLOCK_SIZE => {
                    let max_blength = if self.protocol_version < 30 { OLD_MAX_BLOCK_SIZE } else { MAX_BLOCK_SIZE } as i64;
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    match self.parse_size_arg(&arg, b'b', "block-size", 0, max_blength, false) {
                        Ok(s) => self.o.block_size = s as i32,
                        Err(()) => return Ok(None),
                    }
                }
                OPT_MAX_SIZE => {
                    let a = self.o.max_size_arg.clone().unwrap_or_default();
                    match self.parse_size_arg(&a, b'b', "max-size", 0, -1, false) {
                        Ok(s) => {
                            self.o.max_size = s;
                            self.o.max_size_arg = Some(crate::util::do_big_num(s, 0, None).into_bytes());
                        }
                        Err(()) => return Ok(None),
                    }
                }
                OPT_MIN_SIZE => {
                    let a = self.o.min_size_arg.clone().unwrap_or_default();
                    match self.parse_size_arg(&a, b'b', "min-size", 0, -1, false) {
                        Ok(s) => {
                            self.o.min_size = s;
                            self.o.min_size_arg = Some(crate::util::do_big_num(s, 0, None).into_bytes());
                        }
                        Err(()) => return Ok(None),
                    }
                }
                OPT_BWLIMIT => {
                    let a = self.o.bwlimit_arg.clone().unwrap_or_default();
                    match self.parse_size_arg(&a, b'K', "bwlimit", 512, -1, true) {
                        Ok(s) => {
                            self.o.bwlimit_arg = Some(crate::util::do_big_num(s, 0, None).into_bytes());
                            self.o.bwlimit = ((s + 512) / 1024) as i32;
                        }
                        Err(()) => return Ok(None),
                    }
                }
                OPT_APPEND => {
                    if self.o.am_server != 0 {
                        self.o.append_mode += 1;
                    } else {
                        self.o.append_mode = 1;
                    }
                }
                OPT_LINK_DEST | OPT_COPY_DEST | OPT_COMPARE_DEST => {
                    let want = match opt {
                        OPT_LINK_DEST => LINK_DEST,
                        OPT_COPY_DEST => COPY_DEST,
                        _ => COMPARE_DEST,
                    };
                    if self.o.alt_dest_type != 0 && self.o.alt_dest_type != want {
                        self.o.err_buf = bfmt!(
                            "ERROR: the {} option conflicts with the {} option\n",
                            self.alt_dest_opt(want),
                            self.alt_dest_opt(0)
                        );
                        return Ok(None);
                    }
                    self.o.alt_dest_type = want;
                    if self.o.basis_dir.len() >= MAX_BASIS_DIRS {
                        self.o.err_buf = bfmt!("ERROR: at most {} {} args may be specified\n", MAX_BASIS_DIRS, self.alt_dest_opt(0));
                        return Ok(None);
                    }
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    self.o.basis_dir.push(arg);
                }
                OPT_CHMOD => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    let mut modes = self.o.chmod_modes.take();
                    if !crate::chmod::parse_chmod(&arg, &mut modes) {
                        self.o.chmod_modes = modes;
                        self.o.err_buf = bfmt!("Invalid argument passed to --chmod ({})\n", Bs(&arg));
                        return Ok(None);
                    }
                    self.o.chmod_modes = modes;
                }
                OPT_INFO | OPT_DEBUG => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    let s = String::from_utf8_lossy(&arg).to_string();
                    self.parse_output_words(opt == OPT_INFO, None, &s, USER_PRIORITY)?;
                }
                OPT_USERMAP => {
                    if self.o.usermap.is_some() {
                        self.o.err_buf = if self.o.usermap_via_chown {
                            b"--usermap conflicts with prior --chown.\n".to_vec()
                        } else {
                            b"You can only specify --usermap once.\n".to_vec()
                        };
                        return Ok(None);
                    }
                    self.o.usermap = ctx.next_arg.take();
                    self.o.usermap_via_chown = false;
                    self.o.preserve_uid = 1;
                }
                OPT_GROUPMAP => {
                    if self.o.groupmap.is_some() {
                        self.o.err_buf = if self.o.groupmap_via_chown {
                            b"--groupmap conflicts with prior --chown.\n".to_vec()
                        } else {
                            b"You can only specify --groupmap once.\n".to_vec()
                        };
                        return Ok(None);
                    }
                    self.o.groupmap = ctx.next_arg.take();
                    self.o.groupmap_via_chown = false;
                    self.o.preserve_gid = 1;
                }
                OPT_CHOWN => {
                    let chown = ctx.next_arg.take().unwrap_or_default();
                    let (user, group): (&[u8], Option<&[u8]>) = match chown.iter().position(|&c| c == b':') {
                        Some(p) => (&chown[..p], Some(&chown[p + 1..])),
                        None => (&chown[..], None),
                    };
                    if !user.is_empty() {
                        if self.o.usermap.is_some() {
                            self.o.err_buf = if !self.o.usermap_via_chown {
                                b"--chown conflicts with prior --usermap.\n".to_vec()
                            } else {
                                b"You can only specify a user-affecting --chown once.\n".to_vec()
                            };
                            return Ok(None);
                        }
                        let mut m = b"*:".to_vec();
                        m.extend_from_slice(user);
                        self.o.usermap = Some(m);
                        self.o.usermap_via_chown = true;
                        self.o.preserve_uid = 1;
                    }
                    if let Some(g) = group {
                        if !g.is_empty() {
                            if self.o.groupmap.is_some() {
                                self.o.err_buf = if !self.o.groupmap_via_chown {
                                    b"--chown conflicts with prior --groupmap.\n".to_vec()
                                } else {
                                    b"You can only specify a group-affecting --chown once.\n".to_vec()
                                };
                                return Ok(None);
                            }
                            let mut m = b"*:".to_vec();
                            m.extend_from_slice(g);
                            self.o.groupmap = Some(m);
                            self.o.groupmap_via_chown = true;
                            self.o.preserve_gid = 1;
                        }
                    }
                }
                OPT_HELP => {
                    self.usage(FINFO);
                    bail!(0);
                }
                v if v == b'A' as i32 => {
                    // Built like rsync without SUPPORT_ACLS (the reference build has no libacl).
                    let side = if self.o.am_server != 0 { "server" } else { "client" };
                    self.o.err_buf = bfmt!("ACLs are not supported on this {}\n", side);
                    return Ok(None);
                }
                v if v == b'X' as i32 => self.o.preserve_xattrs += 1,
                OPT_STOP_AFTER => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    let now = crate::io::now();
                    let val = atol(&arg).wrapping_mul(60);
                    if val <= 0 || i64::MAX - val < now {
                        self.o.err_buf = bfmt!("invalid --stop-after value: {}\n", Bs(&arg));
                        return Ok(None);
                    }
                    self.o.stop_at_utime = now + val;
                }
                OPT_STOP_AT => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    let t = self.parse_time(&arg);
                    if t == -1 {
                        self.o.err_buf = bfmt!("invalid --stop-at format: {}\n", Bs(&arg));
                        return Ok(None);
                    }
                    if t <= crate::io::now() {
                        self.o.err_buf = bfmt!("--stop-at time is not in the future: {}\n", Bs(&arg));
                        return Ok(None);
                    }
                    self.o.stop_at_utime = t;
                }
                OPT_STDERR => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    let l = arg.len();
                    if l != 0 && b"errors".starts_with(&arg[..]) {
                        self.o.msgs2stderr = 2;
                    } else if l != 0 && b"all".starts_with(&arg[..]) {
                        self.o.msgs2stderr = 1;
                    } else if l != 0 && b"client".starts_with(&arg[..]) {
                        self.o.msgs2stderr = 0;
                    } else {
                        self.o.err_buf = bfmt!("--stderr mode \"{}\" is not one of errors, all, or client\n", Bs(&arg));
                        return Ok(None);
                    }
                    self.o.saw_stderr_opt = 1;
                }
                v if v >= OPT_REFUSED_BASE => {
                    self.create_refuse_error(v);
                    return Ok(None);
                }
                _ => {
                    let pre = if self.o.am_server != 0 { "on remote machine: " } else { "" };
                    let bad = ctx.bad_option.clone();
                    self.o.err_buf = bfmt!("{}{}: {}\n", pre, Bs(&bad), popt_strerror(opt));
                    return Ok(None);
                }
            }
        }
        if self.o.msgs2stderr != 2 {
            self.o.saw_stderr_opt = 1;
        }
        if self.o.version_opt_cnt != 0 {
            let f = if self.o.version_opt_cnt > 1 && self.o.am_server == 0 { FNONE } else { FINFO };
            self.print_rsync_version(f);
            bail!(0);
        }
        if self.o.max_alloc_arg.is_none() {
            if let Some(v) = std::env::var_os("RSYNC_MAX_ALLOC") {
                use std::os::unix::ffi::OsStrExt;
                if !v.is_empty() {
                    self.o.max_alloc_arg = Some(v.as_bytes().to_vec());
                }
            }
        }
        if let Some(ma) = self.o.max_alloc_arg.clone() {
            match self.parse_size_arg(&ma, b'B', "max-alloc", 1024 * 1024, -1, true) {
                Ok(s) => self.max_alloc = s as usize,
                Err(()) => return Ok(None),
            }
        }
        if self.max_alloc == 0 {
            self.max_alloc = usize::MAX / 2;
        }
        if self.o.old_style_args < 0 {
            let env = std::env::var("RSYNC_OLD_ARGS").ok().filter(|s| !s.is_empty());
            if self.o.am_server == 0 && self.o.protect_args <= 0 && env.is_some() {
                self.o.protect_args = 0;
                self.o.old_style_args = atoi(env.unwrap().as_bytes());
            } else {
                self.o.old_style_args = 0;
            }
        } else if self.o.old_style_args != 0 {
            if self.o.protect_args > 0 {
                self.o.err_buf = b"--secluded-args conflicts with --old-args.\n".to_vec();
                return Ok(None);
            }
            self.o.protect_args = 0;
        }
        if self.o.protect_args < 0 {
            if self.o.am_server != 0 {
                self.o.protect_args = 0;
            } else if let Some(v) = std::env::var("RSYNC_PROTECT_ARGS").ok().filter(|s| !s.is_empty()) {
                self.o.protect_args = if atoi(v.as_bytes()) != 0 { 1 } else { 0 };
            } else {
                self.o.protect_args = 0;
            }
        }
        if let Some(cc) = self.o.checksum_choice.clone() {
            if !cc.eq_ignore_ascii_case(b"auto") && !cc.eq_ignore_ascii_case(b"auto,auto") {
                self.parse_checksum_choice(false)?;
            } else {
                self.o.checksum_choice = None;
            }
        }
        if self.o.human_readable > 1 && argv_in.len() == 2 && self.o.am_server == 0 {
            self.usage(FINFO);
            bail!(0);
        }
        if self.o.compress_choice.is_none() && self.o.do_compression > 1 {
            self.o.compress_choice = Some(b"zlibx".to_vec());
        }
        if let Some(cc) = self.o.compress_choice.clone() {
            if !cc.eq_ignore_ascii_case(b"auto") {
                self.parse_compress_choice(false)?;
            } else {
                self.o.compress_choice = None;
            }
        }
        if self.o.do_compression != 0 || self.o.do_compression_level != CLVL_NOT_SPECIFIED {
            if self.o.do_compression == 0 {
                self.o.do_compression = CPRES_AUTO;
            }
            if self.o.do_compression != 0 && self.o.refused_compress != 0 {
                let r = self.o.refused_compress;
                self.create_refuse_error(r);
                return Ok(None);
            }
            if self.o.do_compression_threads < 0 {
                self.o.do_compression_threads = 0;
            }
            if self.o.am_daemon != 0 && self.o.do_compression_threads > MAX_DAEMON_COMPRESSION_THREADS {
                self.o.do_compression_threads = MAX_DAEMON_COMPRESSION_THREADS;
            }
        }
        if let Some(m) = self.o.outbuf_mode.clone() {
            if self.o.am_server == 0 {
                let mode = m.first().copied().unwrap_or(0).to_ascii_uppercase();
                self.flush_stdout();
                match mode {
                    b'N' | b'U' => self.stdout_mode = crate::log::OutBuf::None,
                    b'L' => self.stdout_mode = crate::log::OutBuf::Line,
                    b'B' | b'F' => self.stdout_mode = crate::log::OutBuf::Full,
                    _ => {
                        self.o.err_buf = b"Invalid --outbuf setting -- specify N, L, or B.\n".to_vec();
                        return Ok(None);
                    }
                }
            }
        }
        let v = self.o.verbose;
        self.set_output_verbosity(v, DEFAULT_PRIORITY)?;
        if self.o.do_stats != 0 {
            let s = if self.o.verbose > 1 { "stats3" } else { "stats2" };
            self.parse_output_words(true, None, s, DEFAULT_PRIORITY)?;
        }
        if self.o.iconv_opt.is_some() && self.o.protect_args != 2 {
            if self.o.am_server == 0 && self.o.iconv_opt.as_deref() == Some(b"-") {
                self.o.iconv_opt = None;
            } else {
                self.o.need_unsorted_flist = 1;
            }
        }
        if self.o.refused_no_iconv != 0 && self.o.iconv_opt.is_none() {
            let r = self.o.refused_no_iconv;
            self.create_refuse_error(r);
            return Ok(None);
        }
        if self.o.fuzzy_basis > 1 {
            self.o.fuzzy_basis = self.o.basis_dir.len() as i32 + 1;
        }
        if orig_protect_args == 2 && self.o.am_server != 0 {
            self.o.protect_args = orig_protect_args;
        }
        if self.o.protect_args == 1 && self.o.am_server != 0 {
            return Ok(Some(ctx.leftovers.clone()));
        }
        if self.o.am_daemon != 0 && self.module_id >= 0 {
            let mut eb = Vec::new();
            if !self.niceness_check_daemon_request(&mut eb) {
                self.o.err_buf = eb;
                return Ok(None);
            }
        }
        let mut argv: Vec<Bytes> = ctx.leftovers.clone();
        if self.o.am_root < 0 && self.o.preserve_xattrs > 1 {
            self.o.err_buf = b"--fake-super conflicts with -XX\n".to_vec();
            return Ok(None);
        }
        if self.o.write_batch != 0 && self.o.read_batch != 0 {
            self.o.err_buf = b"--write-batch and --read-batch can not be used together\n".to_vec();
            return Ok(None);
        }
        if self.o.write_batch > 0 || self.o.read_batch != 0 {
            if self.o.am_server != 0 {
                let w = if self.o.write_batch != 0 { "write" } else { "read" };
                self.rprintf(FINFO, bfmt!("ignoring --{}-batch option sent to server\n", w));
                self.o.read_batch = 0;
                self.o.write_batch = 0;
                self.o.batch_name = None;
            } else if self.o.dry_run != 0 {
                self.o.write_batch = 0;
            }
        } else if self.o.write_batch < 0 && self.o.dry_run != 0 {
            self.o.write_batch = 0;
        }
        if self.o.read_batch != 0 && self.o.files_from.is_some() {
            self.o.err_buf = b"--read-batch cannot be used with --files-from\n".to_vec();
            return Ok(None);
        }
        let rsf = if self.o.remove_source_files == 1 { "source" } else { "sent" };
        if self.o.read_batch != 0 && self.o.remove_source_files != 0 {
            self.o.err_buf = bfmt!("--read-batch cannot be used with --remove-{}-files\n", rsf);
            return Ok(None);
        }
        if self.o.delay_symlinks != 0 && self.o.remove_source_files != 0 {
            self.o.err_buf = bfmt!("--delay-symlinks cannot be used with --remove-{}-files\n", rsf);
            return Ok(None);
        }
        if self.o.delay_symlinks != 0 && self.o.preserve_hard_links != 0 {
            self.o.err_buf = b"--delay-symlinks cannot be used with --hard-links\n".to_vec();
            return Ok(None);
        }
        if self.o.delay_symlinks != 0 && !self.o.basis_dir.is_empty() {
            self.o.err_buf = bfmt!("--delay-symlinks cannot be used with {}\n", self.alt_dest_opt(0));
            return Ok(None);
        }
        if self.o.batch_name.as_ref().map_or(false, |b| b.len() > MAX_BATCH_NAME_LEN) {
            self.o.err_buf = bfmt!("the batch-file name must be {} characters or less.\n", MAX_BATCH_NAME_LEN);
            return Ok(None);
        }
        if self.o.tmpdir.as_ref().map_or(false, |t| t.len() >= MAXPATHLEN - 10) {
            self.o.err_buf = b"the --temp-dir path is WAY too long.\n".to_vec();
            return Ok(None);
        }
        if self.o.max_delete < 0 && self.o.max_delete != i32::MIN {
            self.o.max_delete = 0;
        }
        if self.o.files_from.is_some() {
            if self.o.recurse == 1 {
                self.o.recurse = 0;
            }
            if self.o.xfer_dirs < 0 {
                self.o.xfer_dirs = 1;
            }
        }
        if argv.len() < 2 && self.o.read_batch == 0 && self.o.am_server == 0 {
            self.o.list_only |= 1;
        }
        if self.o.xfer_dirs >= 4 {
            let t = self.rule_template(0);
            self.parse_filter_str_main(b"- /*/*", t, 0)?;
            self.o.recurse = 1;
            self.o.xfer_dirs = 1;
        } else if self.o.recurse != 0 {
            self.o.xfer_dirs = 1;
        } else if self.o.xfer_dirs < 0 {
            self.o.xfer_dirs = if self.o.list_only != 0 { 1 } else { 0 };
        }
        if self.o.relative_paths < 0 {
            self.o.relative_paths = if self.o.files_from.is_some() { 1 } else { 0 };
        }
        if self.o.relative_paths == 0 {
            self.o.implied_dirs = 0;
        }
        if self.o.delete_before + (self.o.delete_during != 0) as i32 + self.o.delete_after > 1 {
            self.o.err_buf = b"You may not combine multiple --delete-WHEN options.\n".to_vec();
            return Ok(None);
        }
        if self.o.delete_before != 0 || self.o.delete_during != 0 || self.o.delete_after != 0 {
            self.o.delete_mode = 1;
        } else if self.o.delete_mode != 0 || self.o.delete_excluded != 0 {
            if self.o.refused_delete_before != 0 {
                if self.o.refused_delete_during == 0 {
                    self.o.delete_during = 1;
                } else {
                    let r = self.o.refused_delete_before;
                    self.create_refuse_error(r);
                    return Ok(None);
                }
            } else if self.o.refused_delete_during != 0 {
                self.o.delete_before = 1;
            }
            self.o.delete_mode = 1;
        }
        if self.o.xfer_dirs == 0 && self.o.delete_mode != 0 {
            self.o.err_buf = b"--delete does not work without --recursive (-r) or --dirs (-d).\n".to_vec();
            return Ok(None);
        }
        if self.o.missing_args == 3 {
            self.o.missing_args = 2;
        }
        if self.o.refused_delete != 0 && (self.o.delete_mode != 0 || self.o.missing_args == 2) {
            let r = self.o.refused_delete;
            self.create_refuse_error(r);
            return Ok(None);
        }
        if self.o.remove_source_files != 0 {
            if self.o.refused_delete != 0 && self.o.am_sender != 0 {
                let r = self.o.refused_delete;
                self.create_refuse_error(r);
                return Ok(None);
            }
            self.o.need_messages_from_generator = 1;
        }
        if self.o.munge_symlinks != 0 && self.o.am_daemon == 0 {
            let prefix = &SYMLINK_PREFIX[..SYMLINK_PREFIX.len() - 1];
            let mut st = crate::syscall::zstat();
            if self.do_stat(prefix, &mut st) == 0 && s_isdir(st.st_mode as u32) {
                self.rprintf(FERROR, bfmt!("Symlink munging is unsafe when a {} directory exists.\n", Bs(prefix)));
                bail!(RERR_UNSUPPORTED);
            }
        }
        if let Some(cr) = self.o.confine_root.clone() {
            if self.o.am_daemon != 0 {
                self.o.confine_root = None;
            } else if cr.first() != Some(&b'/') {
                self.o.err_buf = b"--confine-root must be an absolute path\n".to_vec();
                return Ok(None);
            } else if self.o.insecure_links != 0 {
                self.o.err_buf = b"--insecure-links cannot be combined with --confine-root\n".to_vec();
                return Ok(None);
            } else {
                let (n, l) = self.normalize_path(&cr);
                self.o.confine_root = Some(n);
                self.o.confine_rootlen = l;
            }
        }
        if self.sanitize_paths {
            for a in argv.iter_mut() {
                *a = self.sanitize_path(a, Some(b""), 0, SP_KEEP_DOT_DIRS).unwrap_or_default();
            }
            if let Some(t) = self.o.tmpdir.clone() {
                self.o.tmpdir = self.sanitize_path(&t, None, 0, SP_DEFAULT);
            }
            if let Some(b) = self.o.backup_dir.clone() {
                self.o.backup_dir = self.sanitize_path(&b, None, 0, SP_DEFAULT);
            }
        }
        if self.daemon_filter_list_active() && self.o.am_sender == 0 {
            for which in [self.o.tmpdir.clone(), self.o.backup_dir.clone()].into_iter().flatten() {
                if which.is_empty() {
                    self.o.err_buf = b"Your options have been rejected by the server.\n".to_vec();
                    return Ok(None);
                }
                let clean = self.sanitize_path(&which, Some(b"/"), 0, SP_DEFAULT).unwrap_or(which.clone());
                let dir = if clean.first() == Some(&b'/') && self.module_dirlen > 1 { clean[self.module_dirlen.min(clean.len())..].to_vec() } else { clean };
                if self.check_daemon_filter(FLOG, &dir, true) < 0 {
                    self.o.err_buf = b"Your options have been rejected by the server.\n".to_vec();
                    return Ok(None);
                }
            }
        }
        if self.o.backup_suffix.is_none() {
            self.o.backup_suffix = Some(if self.o.backup_dir.is_some() { Vec::new() } else { BACKUP_SUFFIX.as_bytes().to_vec() });
        }
        let bs = self.o.backup_suffix.clone().unwrap();
        self.o.backup_suffix_len = bs.len();
        if bs.contains(&b'/') {
            self.o.err_buf = bfmt!("--suffix cannot contain slashes: {}\n", Bs(&bs));
            return Ok(None);
        }
        if let Some(bd0) = self.o.backup_dir.clone() {
            self.o.make_backups = 1;
            let mut bd: &[u8] = &bd0;
            while bd.len() >= 2 && bd[0] == b'.' && bd[1] == b'/' {
                bd = &bd[2..];
            }
            if bd == b"." {
                bd = &bd[1..];
            }
            if bd.len() > MAXPATHLEN - 128 {
                self.o.err_buf = b"the --backup-dir path is WAY too long.\n".to_vec();
                return Ok(None);
            }
            self.o.backup_dir_buf = bd.to_vec();
            self.o.backup_dir_len = bd.len() as i32;
            if self.o.backup_dir_len == 0 {
                self.o.backup_dir_len = -1;
                self.o.backup_dir = None;
            } else {
                self.o.backup_dir = Some(bd.to_vec());
                if *self.o.backup_dir_buf.last().unwrap() != b'/' {
                    self.o.backup_dir_buf.push(b'/');
                    self.o.backup_dir_len += 1;
                }
            }
            self.o.backup_dir_remainder = MAXPATHLEN - self.o.backup_dir_len.max(0) as usize;
        }
        if self.o.backup_dir.is_some() {
        } else if self.o.backup_suffix_len == 0 && (self.o.am_server == 0 || self.o.am_sender == 0) {
            let w = if self.o.backup_dir_len < 0 { "when --backup-dir is the same as the dest dir" } else { "without a --backup-dir" };
            self.o.err_buf = bfmt!("--suffix cannot be empty {}\n", w);
            return Ok(None);
        } else if self.o.make_backups != 0 && self.o.delete_mode != 0 && self.o.delete_excluded == 0 && self.o.am_server == 0 {
            let r = bfmt!("P *{}", Bs(&bs));
            self.o.backup_dir_buf = r.clone();
            let t = self.rule_template(0);
            self.parse_filter_str_main(&r, t, 0)?;
        }
        if self.o.make_backups != 0 && self.o.backup_dir.is_none() {
            self.o.omit_dir_times = -1;
        }
        if let Some(sf) = self.o.stdout_format.clone() {
            if self.o.am_server != 0 && log_format_has(Some(&sf), b'I') {
                self.o.stdout_format_has_i = 2;
            } else if log_format_has(Some(&sf), b'i') {
                self.o.stdout_format_has_i = self.o.itemize_changes | 1;
            }
            if !log_format_has(Some(&sf), b'b') && !log_format_has(Some(&sf), b'c') && !log_format_has(Some(&sf), b'C') {
                self.o.log_before_transfer = (self.o.am_server == 0) as i32;
            }
        } else if self.o.itemize_changes != 0 {
            self.o.stdout_format = Some(b"%i %n%L".to_vec());
            self.o.stdout_format_has_i = self.o.itemize_changes;
            self.o.log_before_transfer = (self.o.am_server == 0) as i32;
        }
        if self.o.do_progress != 0 && self.o.am_server == 0 {
            if self.o.log_before_transfer == 0 && self.info_eq(INFO_NAME, 0) {
                self.parse_output_words(true, None, "name", DEFAULT_PRIORITY)?;
            }
            self.parse_output_words(true, None, "FLIST2,PROGRESS", DEFAULT_PRIORITY)?;
        }
        if self.o.dry_run != 0 {
            self.o.do_xfers = 0;
        }
        let it = self.o.io_timeout;
        self.set_io_timeout(it);
        if self.info_gte(INFO_NAME, 1) && self.o.stdout_format.is_none() {
            self.o.stdout_format = Some(b"%n%L".to_vec());
            self.o.log_before_transfer = (self.o.am_server == 0) as i32;
        }
        if self.o.stdout_format_has_i != 0 || log_format_has(self.o.stdout_format.as_deref(), b'o') {
            self.o.stdout_format_has_o_or_i = 1;
        }
        if self.o.logfile_name.is_some() && self.o.am_daemon == 0 {
            if self.o.logfile_format.is_none() {
                self.o.logfile_format = Some(b"%i %n%L".to_vec());
                self.o.logfile_format_has_i = 1;
                self.o.logfile_format_has_o_or_i = 1;
            } else {
                let lf = self.o.logfile_format.clone();
                if log_format_has(lf.as_deref(), b'i') {
                    self.o.logfile_format_has_i = 1;
                }
                if self.o.logfile_format_has_i != 0 || log_format_has(lf.as_deref(), b'o') {
                    self.o.logfile_format_has_o_or_i = 1;
                }
            }
            self.log_init(false)?;
        } else if self.o.am_daemon == 0 {
            self.o.logfile_format = None;
        }
        if self.o.daemon_bwlimit != 0 && (self.o.bwlimit == 0 || self.o.bwlimit > self.o.daemon_bwlimit) {
            self.o.bwlimit = self.o.daemon_bwlimit;
        }
        if self.o.bwlimit != 0 {
            self.bwlimit_writemax = (self.o.bwlimit as usize) * 128;
            if self.bwlimit_writemax < 512 {
                self.bwlimit_writemax = 512;
            }
        }
        if self.o.append_mode != 0 {
            if self.o.whole_file > 0 {
                self.o.err_buf = b"--append cannot be used with --whole-file\n".to_vec();
                return Ok(None);
            }
            if self.o.refused_inplace != 0 {
                let r = self.o.refused_inplace;
                self.create_refuse_error(r);
                return Ok(None);
            }
            self.o.inplace = 1;
        }
        if self.o.write_devices != 0 {
            if self.o.refused_inplace != 0 {
                let r = self.o.refused_inplace;
                self.create_refuse_error(r);
                return Ok(None);
            }
            self.o.inplace = 1;
        }
        if self.o.delay_updates != 0 && self.o.partial_dir.is_none() {
            self.o.partial_dir = Some(b".~tmp~".to_vec());
            self.o.partial_dir_is_tmp = true;
        }
        if self.o.inplace != 0 {
            if self.o.partial_dir.is_some() {
                let a = if self.o.append_mode != 0 { "append" } else { "inplace" };
                let b = if self.o.delay_updates != 0 { "delay-updates" } else { "partial-dir" };
                self.o.err_buf = bfmt!("--{} cannot be used with --{}\n", a, b);
                return Ok(None);
            }
            if self.o.refused_partial != 0 {
                let r = self.o.refused_partial;
                self.create_refuse_error(r);
                return Ok(None);
            }
            self.o.keep_partial = 0;
        } else {
            if self.o.keep_partial != 0 && self.o.partial_dir.is_none() && self.o.am_server == 0 {
                if let Some(p) = std::env::var_os("RSYNC_PARTIAL_DIR") {
                    use std::os::unix::ffi::OsStrExt;
                    if !p.is_empty() {
                        self.o.partial_dir = Some(p.as_bytes().to_vec());
                    }
                }
            }
            if let Some(pd) = self.o.partial_dir.clone() {
                let mut pd = pd;
                if !pd.is_empty() && !self.o.partial_dir_is_tmp {
                    pd = crate::util::clean_fname(&pd, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or(pd);
                }
                if pd.is_empty() || pd == b"." {
                    self.o.partial_dir = None;
                    self.o.partial_dir_is_tmp = false;
                } else {
                    self.o.partial_dir = Some(pd);
                }
                if self.o.partial_dir.is_none() && self.o.refused_partial != 0 {
                    let r = self.o.refused_partial;
                    self.create_refuse_error(r);
                    return Ok(None);
                }
                self.o.keep_partial = 1;
            }
        }
        if let Some(ff) = self.o.files_from.clone() {
            if argv.len() > 2 || (self.o.am_daemon == 0 && self.o.am_server == 0 && argv.len() == 1) {
                self.usage(FERROR);
                bail!(RERR_SYNTAX);
            }
            let mut q = 0i32;
            if ff == b"-" {
                self.o.filesfrom_fd = 0;
                if self.o.am_server != 0 {
                    self.o.filesfrom_host = Some(Vec::new());
                }
            } else if let Some((h, p)) = check_for_hostspec(&ff, Some(&mut q)) {
                if self.o.am_server != 0 {
                    self.o.err_buf = b"The --files-from sent to the server cannot specify a host.\n".to_vec();
                    return Ok(None);
                }
                self.o.files_from = Some(p.clone());
                self.o.filesfrom_host = Some(h);
                if p == b"-" {
                    self.o.err_buf = b"Invalid --files-from remote filename\n".to_vec();
                    return Ok(None);
                }
            } else {
                let mut ff = ff;
                if self.sanitize_paths {
                    ff = self.sanitize_path(&ff, None, 0, SP_DEFAULT).unwrap_or_default();
                    self.o.files_from = Some(ff.clone());
                }
                if self.daemon_filter_list_active() {
                    if ff.is_empty() {
                        self.o.err_buf = b"Your options have been rejected by the server.\n".to_vec();
                        return Ok(None);
                    }
                    let dir = if ff[0] == b'/' { ff[self.module_dirlen.min(ff.len())..].to_vec() } else { ff.clone() };
                    let dir = crate::util::clean_fname(&dir, CFN_COLLAPSE_DOT_DOT_DIRS).unwrap_or_default();
                    if self.check_daemon_filter(FLOG, &dir, false) < 0 {
                        self.o.err_buf = b"Your options have been rejected by the server.\n".to_vec();
                        return Ok(None);
                    }
                }
                let save = self.fs.operator_path_resolve;
                self.fs.operator_path_resolve = self.o.am_daemon != 0;
                let fd = self.open_no_attacker_symlinks(&ff, libc::O_RDONLY, 0);
                self.fs.operator_path_resolve = save;
                if fd < 0 {
                    let e = errno();
                    self.o.err_buf = bfmt!("failed to open files-from file {}: {}\n", Bs(&ff), strerror(e));
                    return Ok(None);
                }
                self.o.filesfrom_fd = fd;
            }
        }
        if self.o.trust_sender != 0 || self.o.am_server != 0 || self.o.read_batch != 0 {
            self.trust_sender_args = true;
            self.trust_sender_filter = true;
        } else if self.o.old_style_args != 0 || self.o.filesfrom_host.is_some() {
            self.trust_sender_args = true;
        }
        self.o.am_starting_up = 0;
        Ok(Some(argv))
    }

    fn parse_daemon_arguments(&mut self, argv_in: &[Bytes]) -> R<Option<Vec<Bytes>>> {
        if self.o.am_daemon != 0 {
            self.o.err_buf = b"Attempt to hack rsync thwarted!\n".to_vec();
            return Ok(None);
        }
        self.o.iconv_opt = None;
        self.o.protect_args = 0;
        let mut ctx = self.popt_context(argv_in, true, false);
        loop {
            let opt = match self.popt_next(&mut ctx) {
                Ok(-1) => break,
                Ok(v) => v,
                Err(e) => {
                    let bad = ctx.bad_option.clone();
                    self.rprintf(FERROR, bfmt!("rsync: {}: {} (in daemon mode)\n", Bs(&bad), popt_strerror(e)));
                    self.rprintf(FERROR, b"(Type \"rsync --daemon --help\" for assistance with daemon mode.)\n".to_vec());
                    bail!(RERR_SYNTAX);
                }
            };
            match opt {
                v if v == b'h' as i32 => {
                    self.daemon_usage(FINFO);
                    bail!(0);
                }
                v if v == b'M' as i32 => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    if !arg.contains(&b'=') {
                        self.rprintf(FERROR, bfmt!("--dparam value is missing an '=': {}\n", Bs(&arg)));
                        self.rprintf(FERROR, b"(Type \"rsync --daemon --help\" for assistance with daemon mode.)\n".to_vec());
                        bail!(RERR_SYNTAX);
                    }
                    self.o.dparam_list.push(arg);
                }
                v if v == b'v' as i32 => self.o.verbose += 1,
                OPT_NICE => {
                    let arg = ctx.next_arg.take().unwrap_or_default();
                    if !self.niceness_parse(&arg) {
                        self.o.err_buf = bfmt!("Invalid argument passed to --nice ({})\n", Bs(&arg));
                        return Ok(None);
                    }
                }
                OPT_NO_NICE => self.niceness_reset(),
                _ => {
                    let bad = ctx.bad_option.clone();
                    self.rprintf(FERROR, bfmt!("rsync: {}: {} (in daemon mode)\n", Bs(&bad), popt_strerror(opt)));
                    self.rprintf(FERROR, b"(Type \"rsync --daemon --help\" for assistance with daemon mode.)\n".to_vec());
                    bail!(RERR_SYNTAX);
                }
            }
        }
        if !self.o.dparam_list.is_empty() && !self.set_dparams(true) {
            bail!(RERR_SYNTAX);
        }
        if self.o.tmpdir.as_ref().map_or(false, |t| t.len() >= MAXPATHLEN - 10) {
            self.o.err_buf = b"the --temp-dir path is WAY too long.\n".to_vec();
            return Ok(None);
        }
        if self.o.daemon_opt == 0 {
            self.rprintf(FERROR, b"Daemon option(s) used without --daemon.\n".to_vec());
            self.rprintf(FERROR, b"(Type \"rsync --daemon --help\" for assistance with daemon mode.)\n".to_vec());
            bail!(RERR_SYNTAX);
        }
        self.o.am_starting_up = 0;
        self.o.daemon_opt = 0;
        self.o.am_daemon = 1;
        Ok(Some(ctx.leftovers.clone()))
    }

    /// safe_arg(): backslash-quote the shell's (and, for options, the wildcards') specials.
    pub fn safe_arg(&self, kind: SafeArgKind, arg: &[u8]) -> Bytes {
        let is_filename_arg = kind == SafeArgKind::File;
        let escapes: Vec<u8> = if is_filename_arg {
            SHELL_CHARS.to_vec()
        } else {
            let mut v = WILD_CHARS.to_vec();
            v.extend_from_slice(SHELL_CHARS);
            v
        };
        let escape_leading_dash = is_filename_arg && arg.first() == Some(&b'-');
        let mut escape_leading_tilde = false;
        let opt: &str = match kind {
            SafeArgKind::Opt(o) => o,
            _ => "",
        };
        let mut extras = 0;
        let do_escape = self.o.protect_args == 0
            && self.o.old_style_args < 2
            && (self.o.old_style_args == 0 || (!is_filename_arg && kind != SafeArgKind::SplitWhenOld));
        if do_escape {
            if arg.first() == Some(&b'~')
                && is_filename_arg
                && self.o.am_sender == 0
                && !self.trust_sender_args
                && ((self.o.relative_paths != 0 && crate::util::find_sub(arg, b"/./").is_none()) || !arg.contains(&b'/'))
            {
                extras += 1;
                escape_leading_tilde = true;
            }
            for i in 0..arg.len() {
                let c = arg[i];
                if c == b'\\' {
                    let next = arg.get(i + 1).copied();
                    if !is_filename_arg || !(next.is_some() && WILD_CHARS.contains(&next.unwrap())) {
                        extras += 1;
                    }
                } else if escapes.contains(&c) {
                    extras += 1;
                }
            }
        }
        if opt.is_empty() && extras == 0 && !escape_leading_dash {
            return arg.to_vec();
        }
        let mut ret = Vec::with_capacity(opt.len() + arg.len() + extras + 3);
        if !opt.is_empty() {
            ret.extend_from_slice(opt.as_bytes());
            ret.push(b'=');
        }
        if escape_leading_dash {
            ret.extend_from_slice(b"./");
        }
        if extras == 0 {
            ret.extend_from_slice(arg);
        } else {
            if escape_leading_tilde {
                ret.push(b'\\');
            }
            for i in 0..arg.len() {
                let c = arg[i];
                if c == b'\\' {
                    let next = arg.get(i + 1).copied();
                    if !is_filename_arg || !(next.is_some() && WILD_CHARS.contains(&next.unwrap())) {
                        ret.push(b'\\');
                    }
                } else if escapes.contains(&c) {
                    ret.push(b'\\');
                }
                ret.push(c);
            }
        }
        ret
    }

    /// server_options(): the args for the remote side.  A None entry marks where the
    /// protected (secluded) args end.
    pub fn server_options(&mut self, args: &mut Vec<Option<Bytes>>) -> R<()> {
        let base = args.len();
        macro_rules! add {
            ($v:expr) => {{
                if args.len() - base >= MAX_SERVER_ARGS {
                    self.rprintf(FERROR, b"argc overflow in server_options().\n".to_vec());
                    bail!(RERR_MALLOC);
                }
                args.push($v);
            }};
        }
        add!(Some(b"--server".to_vec()));
        if self.o.am_sender == 0 {
            add!(Some(b"--sender".to_vec()));
        }
        let o = &self.o;
        let mut a: Vec<u8> = vec![b'-'];
        if o.protect_args != 0 {
            a.push(b's');
        }
        for _ in 0..o.verbose.min(9) {
            a.push(b'v');
        }
        if o.quiet != 0 && o.msgs2stderr != 0 {
            a.push(b'q');
        }
        if o.make_backups != 0 {
            a.push(b'b');
        }
        if o.update_only != 0 {
            a.push(b'u');
        }
        if o.do_xfers == 0 {
            a.push(b'n');
        }
        if o.preserve_links != 0 {
            a.push(b'l');
        }
        if (o.xfer_dirs >= 2 && o.xfer_dirs < 4)
            || (o.xfer_dirs != 0 && o.recurse == 0 && (o.list_only != 0 || (o.delete_mode != 0 && o.am_sender != 0)))
        {
            a.push(b'd');
        }
        if o.am_sender != 0 {
            if o.keep_dirlinks != 0 {
                a.push(b'K');
            }
            if o.prune_empty_dirs != 0 {
                a.push(b'm');
            }
            if o.omit_dir_times > 0 {
                a.push(b'O');
            }
            if o.omit_link_times != 0 {
                a.push(b'J');
            }
            if o.fuzzy_basis != 0 {
                a.push(b'y');
                if o.fuzzy_basis > 1 {
                    a.push(b'y');
                }
            }
        } else {
            if o.copy_links != 0 {
                a.push(b'L');
            }
            if o.copy_dirlinks != 0 {
                a.push(b'k');
            }
        }
        if o.whole_file > 0 {
            a.push(b'W');
        }
        if o.preserve_hard_links != 0 {
            a.push(b'H');
            if o.preserve_hard_links > 1 {
                a.push(b'H');
            }
        }
        if o.preserve_uid != 0 {
            a.push(b'o');
        }
        if o.preserve_gid != 0 {
            a.push(b'g');
        }
        if o.preserve_devices != 0 {
            a.push(b'D');
        }
        if o.preserve_mtimes != 0 {
            a.push(b't');
        }
        if o.preserve_atimes != 0 {
            a.push(b'U');
            if o.preserve_atimes > 1 {
                a.push(b'U');
            }
        }
        if o.preserve_perms != 0 {
            a.push(b'p');
        } else if o.preserve_executability != 0 && o.am_sender != 0 {
            a.push(b'E');
        }
        if o.preserve_acls != 0 {
            a.push(b'A');
        }
        if o.preserve_xattrs != 0 {
            a.push(b'X');
            if o.preserve_xattrs > 1 {
                a.push(b'X');
            }
        }
        if o.recurse != 0 {
            a.push(b'r');
        }
        if o.always_checksum != 0 {
            a.push(b'c');
        }
        if o.cvs_exclude != 0 {
            a.push(b'C');
        }
        if o.ignore_times != 0 {
            a.push(b'I');
        }
        if o.relative_paths != 0 {
            a.push(b'R');
        }
        if o.one_file_system != 0 {
            a.push(b'x');
            if o.one_file_system > 1 {
                a.push(b'x');
            }
        }
        if o.sparse_files != 0 {
            a.push(b'S');
        }
        if o.do_compression == CPRES_ZLIB {
            a.push(b'z');
        }
        self.set_allow_inc_recurse();
        let e = self.maybe_add_e_option();
        a.extend_from_slice(&e);
        if a.len() > 1 {
            add!(Some(a));
        }
        if let Some(ic) = self.o.iconv_opt.clone() {
            let set: &[u8] = match ic.iter().position(|&c| c == b',') {
                Some(p) => &ic[p + 1..],
                None => &ic,
            };
            let s = self.safe_arg(SafeArgKind::Opt("--iconv"), set);
            add!(Some(s));
        }
        if self.o.protect_args != 0 && !self.local_server {
            add!(None);
        }
        let o = self.o.clone();
        if o.list_only > 1 {
            add!(Some(b"--list-only".to_vec()));
        }
        if o.xfer_dirs != 0 && o.recurse == 0 && o.delete_mode != 0 && o.am_sender != 0 {
            add!(Some(b"--no-r".to_vec()));
        }
        if o.do_compression != 0 && o.do_compression_level != CLVL_NOT_SPECIFIED {
            add!(Some(format!("--compress-level={}", o.do_compression_level).into_bytes()));
        }
        if o.preserve_devices != 0 {
            if o.preserve_specials == 0 {
                add!(Some(b"--no-specials".to_vec()));
            }
        } else if o.preserve_specials != 0 {
            add!(Some(b"--specials".to_vec()));
        }
        if o.stdout_format.is_some() && o.am_sender != 0 {
            if o.stdout_format_has_i > 1 {
                add!(Some(b"--log-format=%i%I".to_vec()));
            } else if o.stdout_format_has_i != 0 {
                add!(Some(b"--log-format=%i".to_vec()));
            } else if o.stdout_format_has_o_or_i != 0 {
                add!(Some(b"--log-format=%o".to_vec()));
            } else if o.verbose == 0 {
                add!(Some(b"--log-format=X".to_vec()));
            }
        }
        if o.msgs2stderr == 1 {
            add!(Some(b"--msgs2stderr".to_vec()));
        } else if o.msgs2stderr == 0 {
            add!(Some(b"--no-msgs2stderr".to_vec()));
        }
        if o.block_size != 0 {
            add!(Some(format!("-B{}", o.block_size as u32).into_bytes()));
        }
        if o.io_timeout != 0 {
            add!(Some(format!("--timeout={}", o.io_timeout).into_bytes()));
        }
        if o.bwlimit != 0 {
            add!(Some(format!("--bwlimit={}", o.bwlimit).into_bytes()));
        }
        if let Some(bd) = &o.backup_dir {
            add!(Some(b"--backup-dir".to_vec()));
            let s = self.safe_arg(SafeArgKind::Opt(""), bd);
            add!(Some(s));
        }
        let bs = o.backup_suffix.clone().unwrap_or_default();
        let def: &[u8] = if o.backup_dir.is_some() { b"" } else { BACKUP_SUFFIX.as_bytes() };
        if bs != def {
            let s = self.safe_arg(SafeArgKind::Opt("--suffix"), &bs);
            add!(Some(s));
        }
        if let Some(cc) = &o.checksum_choice {
            let s = self.safe_arg(SafeArgKind::Opt("--checksum-choice"), cc);
            add!(Some(s));
        }
        if o.do_compression == CPRES_ZLIBX {
            add!(Some(b"--new-compress".to_vec()));
        } else if o.compress_choice.is_some() && o.do_compression == CPRES_ZLIB {
            add!(Some(b"--old-compress".to_vec()));
        } else if let Some(cc) = &o.compress_choice {
            let s = self.safe_arg(SafeArgKind::Opt("--compress-choice"), cc);
            add!(Some(s));
        }
        if o.am_sender != 0 {
            if o.max_delete > 0 {
                add!(Some(format!("--max-delete={}", o.max_delete).into_bytes()));
            } else if o.max_delete == 0 {
                add!(Some(b"--max-delete=-1".to_vec()));
            }
            if o.min_size >= 0 {
                let s = self.safe_arg(SafeArgKind::Opt("--min-size"), o.min_size_arg.as_deref().unwrap_or(b""));
                add!(Some(s));
            }
            if o.max_size >= 0 {
                let s = self.safe_arg(SafeArgKind::Opt("--max-size"), o.max_size_arg.as_deref().unwrap_or(b""));
                add!(Some(s));
            }
            if o.delete_before != 0 {
                add!(Some(b"--delete-before".to_vec()));
            } else if o.delete_during == 2 {
                add!(Some(b"--delete-delay".to_vec()));
            } else if o.delete_during != 0 {
                add!(Some(b"--delete-during".to_vec()));
            } else if o.delete_after != 0 {
                add!(Some(b"--delete-after".to_vec()));
            } else if o.delete_mode != 0 && o.delete_excluded == 0 {
                add!(Some(b"--delete".to_vec()));
            }
            if o.delete_excluded != 0 {
                add!(Some(b"--delete-excluded".to_vec()));
            }
            if o.force_delete != 0 {
                add!(Some(b"--force".to_vec()));
            }
            if o.write_batch < 0 {
                add!(Some(b"--only-write-batch=X".to_vec()));
            }
            if o.am_root > 1 {
                add!(Some(b"--super".to_vec()));
            }
            if o.size_only != 0 {
                add!(Some(b"--size-only".to_vec()));
            }
            if o.do_stats != 0 {
                add!(Some(b"--stats".to_vec()));
            }
        } else if let Some(sc) = &o.skip_compress {
            let s = self.safe_arg(SafeArgKind::Opt("--skip-compress"), sc);
            add!(Some(s));
        }
        if let Some(ma) = &o.max_alloc_arg {
            if self.max_alloc != DEFAULT_MAX_ALLOC {
                let s = self.safe_arg(SafeArgKind::Opt("--max-alloc"), ma);
                add!(Some(s));
            }
        }
        if o.missing_args == 2 {
            add!(Some(b"--delete-missing-args".to_vec()));
        } else if o.missing_args == 1 && o.am_sender == 0 {
            add!(Some(b"--ignore-missing-args".to_vec()));
        }
        if o.modify_window_set && o.am_sender != 0 {
            let s = if o.modify_window < 0 {
                format!("-@{}", o.modify_window)
            } else {
                format!("--modify-window={}", o.modify_window)
            };
            add!(Some(s.into_bytes()));
        }
        if o.checksum_seed != 0 {
            add!(Some(format!("--checksum-seed={}", o.checksum_seed).into_bytes()));
        }
        if o.partial_dir.is_some() && o.am_sender != 0 {
            if !o.partial_dir_is_tmp {
                add!(Some(b"--partial-dir".to_vec()));
                let s = self.safe_arg(SafeArgKind::Opt(""), o.partial_dir.as_deref().unwrap());
                add!(Some(s));
            }
            if o.delay_updates != 0 {
                add!(Some(b"--delay-updates".to_vec()));
            }
        } else if o.keep_partial != 0 && o.am_sender != 0 {
            add!(Some(b"--partial".to_vec()));
        }
        if o.delay_symlinks != 0 && o.am_sender != 0 {
            add!(Some(b"--delay-symlinks".to_vec()));
        }
        if o.ignore_errors != 0 {
            add!(Some(b"--ignore-errors".to_vec()));
        }
        if o.copy_unsafe_links != 0 {
            add!(Some(b"--copy-unsafe-links".to_vec()));
        }
        if o.safe_symlinks != 0 {
            add!(Some(b"--safe-links".to_vec()));
        }
        if o.numeric_ids != 0 {
            add!(Some(b"--numeric-ids".to_vec()));
        }
        if o.use_qsort != 0 {
            add!(Some(b"--use-qsort".to_vec()));
        }
        if o.am_sender != 0 {
            if let Some(um) = &o.usermap {
                let s = self.safe_arg(SafeArgKind::Opt("--usermap"), um);
                add!(Some(s));
            }
            if let Some(gm) = &o.groupmap {
                let s = self.safe_arg(SafeArgKind::Opt("--groupmap"), gm);
                add!(Some(s));
            }
            if o.ignore_existing != 0 {
                add!(Some(b"--ignore-existing".to_vec()));
            }
            if o.ignore_non_existing != 0 {
                add!(Some(b"--existing".to_vec()));
            }
            if let Some(t) = &o.tmpdir {
                add!(Some(b"--temp-dir".to_vec()));
                let s = self.safe_arg(SafeArgKind::Opt(""), t);
                add!(Some(s));
            }
            if o.do_fsync != 0 {
                add!(Some(b"--fsync".to_vec()));
            }
            for bd in &o.basis_dir {
                add!(Some(self.alt_dest_opt(0).as_bytes().to_vec()));
                let s = self.safe_arg(SafeArgKind::Opt(""), bd);
                add!(Some(s));
            }
        }
        let where_ = (if o.am_server != 0 { W_CLI } else { W_SRV }) | (if o.am_sender != 0 { W_REC } else { W_SND });
        if let Some(arg) = self.make_output_option(true, None, where_) {
            add!(Some(arg.into_bytes()));
        }
        if o.append_mode != 0 {
            if o.append_mode > 1 {
                add!(Some(b"--append".to_vec()));
            }
            add!(Some(b"--append".to_vec()));
        } else if o.inplace != 0 {
            add!(Some(b"--inplace".to_vec()));
            if o.sparse_files != 0 && o.whole_file == 0 && o.am_sender != 0 {
                add!(Some(b"--no-W".to_vec()));
            }
        }
        if o.files_from.is_some() && (o.am_sender == 0 || o.filesfrom_host.is_some()) {
            if o.filesfrom_host.is_some() {
                add!(Some(b"--files-from".to_vec()));
                let s = self.safe_arg(SafeArgKind::Opt(""), o.files_from.as_deref().unwrap());
                add!(Some(s));
                if o.eol_nulls != 0 {
                    add!(Some(b"--from0".to_vec()));
                }
            } else {
                add!(Some(b"--files-from=-".to_vec()));
                add!(Some(b"--from0".to_vec()));
            }
            if o.relative_paths == 0 {
                add!(Some(b"--no-relative".to_vec()));
            }
        }
        if o.relative_paths != 0 && o.implied_dirs == 0 && (o.am_sender == 0 || self.protocol_version >= 30) {
            add!(Some(b"--no-implied-dirs".to_vec()));
        }
        if o.write_devices != 0 && o.am_sender != 0 {
            add!(Some(b"--write-devices".to_vec()));
        }
        if o.remove_source_files == 1 {
            add!(Some(b"--remove-source-files".to_vec()));
        } else if o.remove_source_files != 0 {
            add!(Some(b"--remove-sent-files".to_vec()));
        }
        if o.copy_devices != 0 && o.am_sender == 0 {
            add!(Some(b"--copy-devices".to_vec()));
        }
        if o.preallocate_files != 0 && o.am_sender != 0 {
            add!(Some(b"--preallocate".to_vec()));
        }
        if o.open_noatime != 0 && o.preserve_atimes <= 1 {
            add!(Some(b"--open-noatime".to_vec()));
        }
        if o.mkpath_dest_arg != 0 && o.am_sender != 0 {
            add!(Some(b"--mkpath".to_vec()));
        }
        if let Some(n) = self.niceness_remote_option() {
            add!(Some(n));
        }
        if !o.remote_options.is_empty() {
            if args.len() - base + o.remote_options.len() > MAX_SERVER_ARGS {
                self.rprintf(FERROR, b"too many remote options specified.\n".to_vec());
                bail!(RERR_SYNTAX);
            }
            for r in &o.remote_options {
                let s = self.safe_arg(SafeArgKind::SplitWhenOld, r);
                args.push(Some(s));
            }
        }
        Ok(())
    }

    /// maybe_add_e_option(): the -e.FLAGS compatibility letters (without the leading '-').
    pub fn maybe_add_e_option(&self) -> Bytes {
        let mut b = Vec::new();
        if self.protocol_version >= 30 {
            b.push(b'e');
            b.push(b'.');
            if self.o.allow_inc_recurse != 0 {
                b.push(b'i');
            }
            b.push(b'L');
            b.push(b's');
            b.push(b'f');
            b.push(b'x');
            b.push(b'C');
            b.push(b'I');
            b.push(b'v');
            b.push(b'u');
        }
        b
    }

    pub fn set_allow_inc_recurse(&mut self) {
        if !self.local_server {
            self.client_info = self.o.shell_cmd.clone().unwrap_or_default();
        } else if self.o.am_server != 0 {
            let e = self.maybe_add_e_option();
            self.client_info = if e.is_empty() { Vec::new() } else { e[1..].to_vec() };
        }
        if self.o.recurse == 0 || self.o.use_qsort != 0 {
            self.o.allow_inc_recurse = 0;
        } else if self.o.am_sender == 0
            && (self.o.delete_before != 0
                || self.o.delete_after != 0
                || self.o.delay_updates != 0
                || self.o.delay_symlinks != 0
                || self.o.prune_empty_dirs != 0)
        {
            self.o.allow_inc_recurse = 0;
        } else if self.o.am_server != 0 && !self.client_info.contains(&b'i') {
            self.o.allow_inc_recurse = 0;
        }
    }

    // ---- usage.c ----

    fn info_flags(&self) -> Vec<String> {
        let mut v = vec![
            "*Capabilities".to_string(),
            "64-bit files".into(),
            format!("{}-bit inums", std::mem::size_of::<libc::ino_t>() * 8),
            format!("{}-bit timestamps", std::mem::size_of::<libc::time_t>() * 8),
            "64-bit long ints".into(),
            "socketpairs".into(),
            "symlinks".into(),
            "symtimes".into(),
            "hardlinks".into(),
            "hardlink-specials".into(),
            "hardlink-symlinks".into(),
            "IPv6".into(),
            "atimes".into(),
            "batchfiles".into(),
            "inplace".into(),
            "append".into(),
            "ACLs".into(),
            "xattrs".into(),
            "optional secluded-args".into(),
            "iconv".into(),
            "prealloc".into(),
            "stop-at".into(),
            "no crtimes".into(),
            "no IDN".into(),
            "*Optimizations".into(),
            "no SIMD-roll".into(),
            "no asm-roll".into(),
            "no openssl-crypto".into(),
            "no asm-MD5".into(),
        ];
        v.shrink_to_fit();
        v
    }

    fn print_info_flags(&mut self, f: i32) {
        let as_json_start = f == FNONE;
        let mut as_json = if as_json_start { 1 } else { 0 };
        let flags = self.info_flags();
        let mut line_buf = String::new();
        let mut j = 0;
        let mut out_json = String::new();
        loop {
            let s = flags.get(j).cloned();
            let next = flags.get(j + 1).cloned();
            let need_comma = s.is_some() && next.as_ref().map_or(false, |n| !n.starts_with('*'));
            let item_len;
            let mut item_buf = String::new();
            match &s {
                None => item_len = 1000,
                Some(st) if st.starts_with('*') => item_len = 1000,
                Some(st) if as_json != 0 => {
                    let space = st.find(' ');
                    let is_no = space.is_some() && st.starts_with("no ");
                    let is_bits = space.is_some() && st.as_bytes()[0].is_ascii_digit();
                    let quot = if space.is_some() && !is_no && !is_bits { "\"" } else { "" };
                    let item = match space {
                        Some(sp) => &st[sp + 1..],
                        None => &st[..],
                    };
                    let val: String = if space.is_none() {
                        "true".into()
                    } else if is_no {
                        "false".into()
                    } else if is_bits {
                        let sp = space.unwrap();
                        let v = &st[..sp];
                        match v.find('-') {
                            Some(d) => v[..d].to_string(),
                            None => v.to_string(),
                        }
                    } else {
                        st[..space.unwrap()].to_string()
                    };
                    let mut name = item.to_string();
                    if is_bits {
                        name.pop();
                        name.push_str("_bits");
                        name = name.replacen("-bits", "_bits", 1);
                    }
                    let name: String = name.chars().map(|c| if c == ' ' || c == '-' { '_' } else { c }).collect();
                    item_buf = format!(" \"{}\": {}{}{}{}", name, quot, val, quot, if need_comma { "," } else { "" });
                    item_len = item_buf.len();
                }
                Some(st) => {
                    item_buf = format!(" {}{}", st, if need_comma { "," } else { "" });
                    item_len = item_buf.len();
                }
            }
            if !line_buf.is_empty() && line_buf.len() + item_len >= 75 {
                if as_json != 0 {
                    out_json.push_str(&format!("   {}\n", line_buf));
                } else {
                    self.rprintf(f, bfmt!("   {}\n", line_buf));
                }
                line_buf.clear();
            }
            let st = match s {
                None => break,
                Some(x) => x,
            };
            if let Some(rest) = st.strip_prefix('*') {
                if as_json != 0 {
                    if as_json == 2 {
                        out_json.push_str("  }");
                    } else {
                        as_json = 2;
                    }
                    let mut nm = rest.to_string();
                    let first = nm.remove(0).to_ascii_lowercase();
                    out_json.push_str(&format!(",\n  \"{}{}\": {{\n", first, nm));
                } else {
                    self.rprintf(f, bfmt!("{}:\n", rest));
                }
            } else {
                line_buf.push_str(&item_buf);
            }
            j += 1;
        }
        if as_json == 2 {
            out_json.push_str("  }");
        }
        if as_json_start {
            self.write_stdout(out_json.as_bytes());
        }
    }

    fn output_nno_list(&mut self, f: i32, name: &str, list: &str) {
        if f != FNONE {
            self.rprintf(f, bfmt!("{}:\n", name));
            self.rprintf(f, bfmt!("    {}\n", list));
            return;
        }
        let nm: String = name.chars().map(|c| if c == ' ' { '_' } else { c.to_ascii_lowercase() }).collect();
        let toks: Vec<&str> = list.split(' ').filter(|t| !t.starts_with('(') && !t.is_empty()).collect();
        let mut s = format!(",\n  \"{}\": [\n   ", nm);
        for (i, t) in toks.iter().enumerate() {
            s.push_str(&format!(" \"{}\"{}", t, if i + 1 < toks.len() { "," } else { "" }));
        }
        s.push_str("\n  ]");
        self.write_stdout(s.as_bytes());
    }

    pub fn print_rsync_version(&mut self, f: i32) {
        let copyright = format!("(C) 1996-{} by Andrew Tridgell, Wayne Davison, and others.", LATEST_YEAR);
        let url = "https://rsync.samba.org/";
        if f == FNONE {
            let mut s = String::new();
            let mut first = true;
            let mut jl = |n: &str, v: &str| {
                s.push_str(&format!("{}\n  \"{}\": \"{}\"", if first { '{' } else { ',' }, n, v));
                first = false;
            };
            jl("program", RSYNC_NAME);
            jl("version", RSYNC_VERSION);
            jl("protocol", &format!("{}.{}", PROTOCOL_VERSION, SUBPROTOCOL_VERSION));
            jl("copyright", &copyright);
            jl("url", url);
            self.write_stdout(s.as_bytes());
        } else {
            self.rprintf(f, bfmt!("{}  version {}  protocol version {}\n", RSYNC_NAME, RSYNC_VERSION, PROTOCOL_VERSION));
            self.rprintf(f, bfmt!("Copyright {}\n", copyright));
            self.rprintf(f, bfmt!("Web site: {}\n", url));
        }
        self.print_info_flags(f);
        let (c, z, a) = self.nno_lists();
        self.output_nno_list(f, "Checksum list", &c);
        self.output_nno_list(f, "Compress list", &z);
        self.output_nno_list(f, "Daemon auth list", &a);
        if f == FNONE {
            let s = ",\n  \"license\": \"GPLv3\",\n  \"caveat\": \"rsync comes with ABSOLUTELY NO WARRANTY\"\n}\n";
            self.write_stdout(s.as_bytes());
            self.flush_stdout();
            return;
        }
        self.rprintf(f, b"\n".to_vec());
        self.rprintf(f, b"rsync comes with ABSOLUTELY NO WARRANTY.  This is free software, and you\n".to_vec());
        self.rprintf(f, b"are welcome to redistribute it under certain conditions.  See the GNU\n".to_vec());
        self.rprintf(f, b"General Public Licence for details.\n".to_vec());
    }

    pub fn usage(&mut self, f: i32) {
        self.print_rsync_version(f);
        let mut s = String::new();
        s.push('\n');
        s.push_str("rsync is a file transfer program capable of efficient remote update\n");
        s.push_str("via a fast differencing algorithm.\n");
        s.push('\n');
        s.push_str("Usage: rsync [OPTION]... SRC [SRC]... DEST\n");
        s.push_str("  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST:DEST\n");
        s.push_str("  or   rsync [OPTION]... SRC [SRC]... [USER@]HOST::DEST\n");
        s.push_str("  or   rsync [OPTION]... SRC [SRC]... rsync://[USER@]HOST[:PORT]/DEST\n");
        s.push_str("  or   rsync [OPTION]... [USER@]HOST:SRC [DEST]\n");
        s.push_str("  or   rsync [OPTION]... [USER@]HOST::SRC [DEST]\n");
        s.push_str("  or   rsync [OPTION]... rsync://[USER@]HOST[:PORT]/SRC [DEST]\n");
        s.push_str("The ':' usages connect via remote shell, while '::' & 'rsync://' usages connect\n");
        s.push_str("to an rsync daemon, and require SRC or DEST to start with a module name.\n");
        s.push('\n');
        s.push_str("Options\n");
        for l in s.split_inclusive('\n') {
            self.rprintf(f, l.as_bytes().to_vec());
        }
        for l in crate::help::HELP_RSYNC.split_inclusive('\n') {
            self.rprintf(f, l.as_bytes().to_vec());
        }
        let tail = "\nUse \"rsync --daemon --help\" to see the daemon-mode command-line options.\nPlease see the rsync(1) and rsyncd.conf(5) manpages for full documentation.\nSee https://rsync.samba.org/ for updates, bug reports, and answers\n";
        for l in tail.split_inclusive('\n') {
            self.rprintf(f, l.as_bytes().to_vec());
        }
    }

    pub fn daemon_usage(&mut self, f: i32) {
        self.print_rsync_version(f);
        self.rprintf(f, b"\n".to_vec());
        self.rprintf(f, b"Usage: rsync --daemon [OPTION]...\n".to_vec());
        for l in crate::help::HELP_RSYNCD.split_inclusive('\n') {
            self.rprintf(f, l.as_bytes().to_vec());
        }
        self.rprintf(f, b"\n".to_vec());
        self.rprintf(f, b"If you were not trying to invoke rsync as a daemon, avoid using any of the\n".to_vec());
        self.rprintf(f, b"daemon-specific rsync options.  See also the rsyncd.conf(5) manpage.\n".to_vec());
    }
}

/// strtoll(s, &end, 0) with the whole string consumed.
fn parse_c_ll(s: &str) -> Option<i64> {
    let t = s.trim_start();
    if t.is_empty() {
        return if s.is_empty() { Some(0) } else { None };
    }
    let (neg, body) = match t.as_bytes()[0] {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    let (radix, digits) = if body.starts_with("0x") || body.starts_with("0X") {
        (16, &body[2..])
    } else if body.starts_with('0') && body.len() > 1 {
        (8, &body[1..])
    } else {
        (10, body)
    };
    if digits.is_empty() {
        return if radix == 8 { Some(0) } else { None };
    }
    let v = i128::from_str_radix(digits, radix).ok()?;
    let v = if neg { -v } else { v };
    Some(v.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}
