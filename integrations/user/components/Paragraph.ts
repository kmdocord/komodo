import type { GPUIText } from "@kmdo/types/gpui";

export function Paragraph(
  text: string,
  options: Omit<GPUIText, "type" | "text"> & {
    size?: "sm" | "md" | "lg";
    weight?: "normal" | "bold";
  } = {},
): GPUIText {
  const { size, weight, ...element } = options;
  const fontSize = size === "sm" ? 12 : size === "lg" ? 18 : undefined;
  return {
    type: "text",
    text,
    ...element,
    ...(fontSize || weight ? {
      style: {
        ...element.style,
        ...(fontSize ? { fontSize } : {}),
        ...(weight ? { fontWeight: weight === "bold" ? 700 : 400 } : {}),
      },
    } : {}),
  };
}
