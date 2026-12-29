export enum Architecture {
  X64 = "x64",
  ARM64 = "ARM64",
}

export enum Platform {
  Linux = "Linux",
  OSX = "macOS",
  Windows = "Windows",
}

export enum Channel {
  Development = "development",
}

export interface Manifest {
  channel: Channel;
  architecture: Architecture;
  platform: Platform;
}

export const platformQueryMap: Record<Platform, "linux" | "osx" | "win"> = {
  [Platform.Linux]: "linux",
  [Platform.OSX]: "osx",
  [Platform.Windows]: "win",
};

export const archQueryMap: Record<Architecture, "x64" | "arm64"> = {
  [Architecture.X64]: "x64",
  [Architecture.ARM64]: "arm64",
};
