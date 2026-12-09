# Multi-stage build: the SDK renders the assemblies, the runtime image carries only what runs.
# Build from the repository root so the solution and the shared build props are in context:
#   docker build -f docker/Dockerfile -t tdsproxy-server .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /source

# Bring in the whole build inputs, then restore and publish in one pass. Restoring from a partial
# project list and publishing with --no-restore does not work here: the project graph pulls in the
# solution's neighbours, so the restore would have to resolve packages it never saw.
COPY Directory.Build.props Version.props ./
COPY src/ src/
RUN dotnet publish src/TDSProxy.Server/TDSProxy.Server.csproj \
	-c Release \
	-o /app \
	-p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/runtime:10.0 AS runtime
WORKDIR /app

# The proxy is a network service; run it as a non-root user that owns nothing but its own files.
RUN groupadd --system --gid 1001 tdsproxy \
	&& useradd --system --uid 1001 --gid tdsproxy --shell /usr/sbin/nologin tdsproxy

COPY --from=build /app ./

# The sample authenticator ships as a plugin the default appsettings.json points at.
RUN mkdir -p /app/plugins /certs \
	&& cp /app/SampleAuthenticator.dll /app/plugins/ \
	&& chown -R tdsproxy:tdsproxy /app

USER tdsproxy

# 1433 is the conventional SQL Server port; -p maps a different host port if the host needs it.
EXPOSE 1433

# SIGTERM must reach the process directly (no shell) so Program's ProcessExit hook can stop the
# listeners and flush Serilog; the exec form is what makes that possible.
ENTRYPOINT ["dotnet", "TDSProxy.Server.dll"]
