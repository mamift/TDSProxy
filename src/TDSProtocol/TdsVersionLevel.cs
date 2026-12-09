using JetBrains.Annotations;

namespace TDSProtocol
{
	/// <summary>
	/// Semantic TDS protocol level, derived from the DWORD in LOGIN7's TDSVersion field.
	/// </summary>
	/// <remarks>
	/// TDS 8.0 only changes the transport (TLS is established before PRELOGIN); it does not change the
	/// LOGIN7 or token layouts, which remain the TDS 7.4 ones. The levels are therefore ordered so that a
	/// TDS 8.0 session compares as "at least 7.4" for every structural decision.
	/// </remarks>
	[PublicAPI]
	public enum TdsVersionLevel
	{
		Unknown = 0,
		Tds70,
		Tds71,
		Tds72,
		Tds73A,
		Tds73B,
		Tds74,
		Tds80
	}

	/// <summary>
	/// Known TDS version DWORDs and helpers to map them to a <see cref="TdsVersionLevel"/>.
	/// </summary>
	[PublicAPI]
	public static class TdsVersions
	{
		public const uint Tds70 = 0x07000000;
		public const uint Tds71 = 0x71000001;
		public const uint Tds72 = 0x72090002;
		public const uint Tds73A = 0x730A0003;
		public const uint Tds73B = 0x730B0003;
		public const uint Tds74 = 0x74000004;

		/// <summary>
		/// TDS 8.0's LOGIN7 TDSVersion value (third-party sourced, see project-docs/done/sql-server-2025-tds-8.md).
		/// Only the transport differs from 7.4, so this level must satisfy every "7.4 or later" check.
		/// </summary>
		public const uint Tds80 = 0x08000000;

		/// <summary>
		/// Maps a LOGIN7 TDSVersion DWORD to its semantic level. Values that are not recognised at all map
		/// to <see cref="TdsVersionLevel.Unknown"/>, which callers treat as pre-7.2 (the most conservative
		/// layout).
		/// </summary>
		public static TdsVersionLevel LevelOf(uint tdsVersion)
		{
			// TDS 8.0 (0x08000000) is numerically *below* the TDS 7.x encodings (which put 0x71-0x74 in the
			// major byte), so it has to be recognised before any threshold comparison.
			if ((tdsVersion >> 24) == 0x08)
				return TdsVersionLevel.Tds80;

			if (tdsVersion >= 0x74000000)
				return TdsVersionLevel.Tds74;
			if (tdsVersion >= 0x730B0003)
				return TdsVersionLevel.Tds73B;
			if (tdsVersion >= 0x730A0003)
				return TdsVersionLevel.Tds73A;
			if (tdsVersion >= 0x72000000)
				return TdsVersionLevel.Tds72;
			if (tdsVersion >= 0x07010000)
				return TdsVersionLevel.Tds71;
			if (tdsVersion >= 0x07000000)
				return TdsVersionLevel.Tds70;

			return TdsVersionLevel.Unknown;
		}

		/// <summary>
		/// True when the version uses the TDS 7.2+ token layouts (32-bit Message LineNumber, 64-bit Done
		/// row count, the extra LOGIN7 change-password fields).
		/// </summary>
		public static bool IsAtLeast72(uint tdsVersion) => LevelOf(tdsVersion) >= TdsVersionLevel.Tds72;

		/// <summary>
		/// True when the version uses the TDS 7.4+ LOGIN7 layout (the FeatureExt extension block).
		/// </summary>
		public static bool IsAtLeast74(uint tdsVersion) => LevelOf(tdsVersion) >= TdsVersionLevel.Tds74;

		/// <summary>
		/// Clamps a LOGIN7 version to the highest dialect supported on a plaintext 7.x server leg.
		/// TDS 8.0 (0x08000000) is structurally 7.4, so it has to be rewritten: its numeric value is
		/// below the 7.x encodings and would otherwise reach the server unchanged.
		/// </summary>
		public static uint ClampTo74(uint tdsVersion) =>
			IsAtLeast74(tdsVersion) ? Tds74 : tdsVersion;
	}
}
