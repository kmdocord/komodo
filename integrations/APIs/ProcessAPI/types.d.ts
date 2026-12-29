export interface ProcessAPI {
  pid(): number;
  platform(): string;
  isLinux(): boolean;
  isWindows(): boolean;
  isMacOS(): boolean;
}
