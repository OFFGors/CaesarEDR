using System;
using System.Collections.Generic;

namespace CaesarSensor.Models
{
    internal sealed class TrackedProcess
    {
        public int Pid { get; }
        public DateTime StartTimeUtc { get; }
        public DateTime TrackedAtUtc { get; }
        public string ImagePath { get; set; }
        public string Sha256 { get; set; }
        public string TrustTier { get; set; }
        public bool FileMissingOnDisk { get; set; }
        public int VerifiedParentPid { get; set; }
        public DateTime? VerifiedParentStartTimeUtc { get; set; }
        public string VerifiedParentImagePath { get; set; } = "";
        public bool IsSuspended { get; set; }
        public bool IsHeldInSoftQuarantine { get; set; }
        public object SyncLock { get; } = new();
        public HashSet<string> ActiveEventScopes { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, DateTime> ScopeCooldownUntilUtc { get; } = new(StringComparer.Ordinal);

        public TrackedProcess(int pid, DateTime startTimeUtc, string imagePath, string sha256, string trustTier, bool fileMissingOnDisk)
        {
            Pid = pid;
            StartTimeUtc = startTimeUtc;
            TrackedAtUtc = DateTime.UtcNow;
            ImagePath = imagePath;
            Sha256 = sha256;
            TrustTier = trustTier;
            FileMissingOnDisk = fileMissingOnDisk;
        }
    }

    internal readonly record struct RecentChildParent(
        int ParentPid,
        string ImagePath,
        DateTime SeenUtc,
        string ChildProcessGuid = "",
        string FinalImagePath = "",
        string ParentImagePath = "",
        string ParentTrustTier = "",
        bool LaunchedViaTrustedJunction = false);
}
