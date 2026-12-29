export type GPUIAction = string;

export interface GPUIBase {
  id?: string;
  className?: string;
  style?: Readonly<GPUIStyle>;
}

export interface GPUIStyle {
  color?: string;
  background?: string;
  borderColor?: string;
  borderRadius?: number;
  padding?: readonly number[];
  gap?: number;
  fontSize?: number;
  fontWeight?: string | number;
  opacity?: number;
}

export interface GPUIText extends GPUIBase {
  type: "text";
  text: string;
  tone?: "normal" | "muted" | "positive" | "warning" | "danger";
}

export interface GPUIIcon extends GPUIBase {
  type: "icon";
  name: string;
  size?: "small" | "medium" | "large";
}

export interface GPUIButton extends GPUIBase {
  type: "button";
  label: string;
  action: GPUIAction;
  intent?: "normal" | "primary" | "danger";
  disabled?: boolean;
}

export interface GPUIToggle extends GPUIBase {
  type: "toggle";
  label: string;
  value: boolean;
  action: GPUIAction;
}

export interface GPUITextInput extends GPUIBase {
  type: "text-input";
  label: string;
  value?: string;
  placeholder?: string;
  action: GPUIAction;
}

export interface GPUISelect extends GPUIBase {
  type: "select";
  label: string;
  value: string;
  options: readonly { label: string; value: string }[];
  action: GPUIAction;
}

export interface GPUIDivider extends GPUIBase {
  type: "divider";
}

export interface GPUIContainer extends GPUIBase {
  type: "row" | "column" | "section";
  title?: string;
  children: readonly GPUIElement[];
}

export type GPUIElement =
  | GPUIText
  | GPUIIcon
  | GPUIButton
  | GPUIToggle
  | GPUITextInput
  | GPUISelect
  | GPUIDivider
  | GPUIContainer;

export interface GPUISettingsPage {
  id: string;
  title: string;
  icon?: string;
  render(): readonly GPUIElement[];
  onAction?(action: GPUIAction, value?: string | boolean): void | Promise<void>;
}

export interface GPUIAPI {
  text(text: string, options?: Omit<GPUIText, "type" | "text">): GPUIText;
  icon(name: string, options?: Omit<GPUIIcon, "type" | "name">): GPUIIcon;
  button(
    label: string,
    action: string,
    options?: Omit<GPUIButton, "type" | "label" | "action">,
  ): GPUIButton;
  toggle(label: string, value: boolean, action: string): GPUIToggle;
  input(
    label: string,
    action: string,
    options?: Pick<GPUITextInput, "value" | "placeholder">,
  ): GPUITextInput;
  select(label: string, value: string, options: GPUISelect["options"], action: string): GPUISelect;
  badge(text: string, tone?: GPUIText["tone"]): GPUIText;
  row(...children: GPUIElement[]): GPUIContainer;
  column(...children: GPUIElement[]): GPUIContainer;
  section(title: string, ...children: GPUIElement[]): GPUIContainer;
  card(title: string, ...children: GPUIElement[]): GPUIContainer;
  divider(): GPUIDivider;
}

export interface PluginSettingsAPI {
  register(page: GPUISettingsPage): () => void;
  open(id: string): void;
}
