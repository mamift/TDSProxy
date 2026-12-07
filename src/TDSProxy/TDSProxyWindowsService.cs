using System.Runtime.Versioning;
using System.ServiceProcess;

namespace TDSProxy
{
	/// <summary>
	/// Thin <see cref="ServiceBase"/> shim that hosts a <see cref="TDSProxyService"/> when the process
	/// is started by the Windows service control manager. Everything of substance lives in
	/// <see cref="TDSProxyService"/> so that it can also run as a plain console application.
	/// </summary>
	[SupportedOSPlatform("windows")]
	internal sealed class TDSProxyWindowsService : ServiceBase
	{
		private readonly TDSProxyService _service;

		public TDSProxyWindowsService(TDSProxyService service)
		{
			_service = service;
			CanPauseAndContinue = true;
			ServiceName = "TDSProxy";
		}

		protected override void OnStart(string[] args) => _service.Start(args);

		protected override void OnStop() => _service.Stop();

		protected override void OnPause() => _service.Pause();

		protected override void OnContinue() => _service.Continue();

		protected override void OnCustomCommand(int command) => _service.CustomCommand(command);

		protected override void Dispose(bool disposing)
		{
			if (disposing)
				_service.Dispose();
			base.Dispose(disposing);
		}
	}
}
