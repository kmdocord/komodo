import { createKISSAPI } from "../../../src/index";
export type { KISSAPI, KISSTheme, KISSRule } from "../../../src/index";

export function createAPI() {
  return createKISSAPI();
}
