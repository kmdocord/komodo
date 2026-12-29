import type { KmdoClientAPI } from "@kmdo/types";
import type { RPCActivity } from "../../integrations/APIs/RPCAPI/types";
import definePlugin from "@utils/types";

interface CustomRPCSettings {
  enabled: boolean;
  applicationId: string;
  details: string;
  state: string;
  imageKey: string;
}

const SETTINGS_PATH = "plugins/custom-rpc/settings.json";
const DEFAULTS: CustomRPCSettings = {
  enabled: false,
  applicationId: "",
  details: "",
  state: "",
  imageKey: "",
};

function encodeUtf8(value: string): Uint8Array {
  const encoded = encodeURIComponent(value);
  const bytes: number[] = [];
  for (let index = 0; index < encoded.length; index++) {
    if (encoded[index] === "%") {
      bytes.push(Number.parseInt(encoded.slice(index + 1, index + 3), 16));
      index += 2;
    } else {
      bytes.push(encoded.charCodeAt(index));
    }
  }
  return new Uint8Array(bytes);
}

function decodeUtf8(bytes: Uint8Array): string {
  let encoded = "";
  for (const byte of bytes) encoded += `%${byte.toString(16).padStart(2, "0")}`;
  try {
    return decodeURIComponent(encoded);
  } catch {
    return "";
  }
}

function decodeSettings(bytes: Uint8Array): CustomRPCSettings {
  try {
    const value: unknown = JSON.parse(decodeUtf8(bytes));
    if (!value || typeof value !== "object") return { ...DEFAULTS };
    const record = value as Record<string, unknown>;
    return {
      enabled: record.enabled === true,
      applicationId: typeof record.applicationId === "string" ? record.applicationId : "",
      details: typeof record.details === "string" ? record.details : "",
      state: typeof record.state === "string" ? record.state : "",
      imageKey: typeof record.imageKey === "string" ? record.imageKey : "",
    };
  } catch {
    return { ...DEFAULTS };
  }
}

export async function activate(kmdo: KmdoClientAPI): Promise<() => void> {
  let settings = decodeSettings(await kmdo.fs.read(SETTINGS_PATH).catch(() => new Uint8Array()));

  const save = async () => {
    await kmdo.fs.write(SETTINGS_PATH, encodeUtf8(JSON.stringify(settings)));
  };

  const activity = (): RPCActivity => ({
    applicationId: settings.applicationId,
    name: "Discord",
    ...(settings.details ? { details: settings.details } : {}),
    ...(settings.state ? { state: settings.state } : {}),
    ...(settings.imageKey ? { largeImageKey: settings.imageKey } : {}),
  });

  const apply = async () => {
    if (!settings.applicationId.trim()) {
      throw new Error("Add your Discord application ID before enabling Custom RPC.");
    }
    await kmdo.rpc.setActivity(activity());
  };

  if (settings.enabled && settings.applicationId) {
    await apply().catch((error: unknown) => {
      const detail = error instanceof Error ? error.message : String(error);
      kmdo.sys.notify({
        title: "Custom RPC",
        body: `Could not restore activity. ${detail}`,
      });
    });
  }

  const unregister = kmdo.ui.registerSettingsPage({
    id: "kmdo.custom-rpc",
    title: "Custom RPC",
    icon: "activity",
    render() {
      return [
        kmdo.ui.section(
          "Discord Rich Presence",
          kmdo.ui.text("Use a Discord application ID and optional activity text."),
          kmdo.ui.input("Application ID", "rpc.application-id", {
            value: settings.applicationId,
            placeholder: "Your Discord application ID",
          }),
          kmdo.ui.input("Details", "rpc.details", {
            value: settings.details,
            placeholder: "What you are doing",
          }),
          kmdo.ui.input("State", "rpc.state", {
            value: settings.state,
            placeholder: "A second line of activity text",
          }),
          kmdo.ui.input("Large image key", "rpc.image-key", {
            value: settings.imageKey,
            placeholder: "Optional Discord asset key",
          }),
          kmdo.ui.toggle("Enable activity", settings.enabled, "rpc.enabled"),
          kmdo.ui.row(
            kmdo.ui.button("Apply now", "rpc.apply", { intent: "primary" }),
            kmdo.ui.button("Clear activity", "rpc.clear"),
          ),
        ),
      ];
    },
    async onAction(action, value) {
      if (action === "rpc.application-id" && typeof value === "string") {
        settings.applicationId = value.trim();
      } else if (action === "rpc.details" && typeof value === "string") {
        settings.details = value;
      } else if (action === "rpc.state" && typeof value === "string") {
        settings.state = value;
      } else if (action === "rpc.image-key" && typeof value === "string") {
        settings.imageKey = value.trim();
      } else if (action === "rpc.enabled" && typeof value === "boolean") {
        if (value && !settings.applicationId.trim()) {
          throw new Error("Add your Discord application ID before enabling Custom RPC.");
        }
        settings.enabled = value;
        if (value) await apply();
        else await kmdo.rpc.clearActivity();
      } else if (action === "rpc.apply") {
        settings.enabled = true;
        await apply();
      } else if (action === "rpc.clear") {
        settings.enabled = false;
        await kmdo.rpc.clearActivity();
      } else {
        return;
      }
      await save();
    },
  });

  return () => {
    unregister();
    if (settings.enabled) void kmdo.rpc.clearActivity();
  };
}

export default definePlugin({
  name: "Custom RPC",
  description: "Set a custom Discord Rich Presence activity.",
  start: activate,
});
