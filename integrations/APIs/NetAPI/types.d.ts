export interface NetRequest {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}
export interface NetResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}
export interface NetOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}
export interface NetAPI {
  request(request: NetRequest): Promise<NetResponse>;
  get(url: string, options?: NetOptions): Promise<NetResponse>;
  post(url: string, body: string, options?: NetOptions): Promise<NetResponse>;
  put(url: string, body: string, options?: NetOptions): Promise<NetResponse>;
  patch(url: string, body: string, options?: NetOptions): Promise<NetResponse>;
  delete(url: string, options?: NetOptions): Promise<NetResponse>;
}
