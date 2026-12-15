import { useTheme } from "next-themes";
import { Monitor, Moon, Sun } from "lucide-react";
import { DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem } from "@/components/ui/dropdown-menu";

export const ThemeChoices = () => {
  const { theme, setTheme } = useTheme();
  return (
    <>
      <DropdownMenuLabel className="field-label font-normal">Appearance</DropdownMenuLabel>
      <DropdownMenuRadioGroup value={theme ?? "system"} onValueChange={setTheme}>
        {[
          { value: "light", label: "Light", Icon: Sun },
          { value: "dark", label: "Dark", Icon: Moon },
          { value: "system", label: "Match device", Icon: Monitor },
        ].map(({ value, label, Icon }) => (
          <DropdownMenuRadioItem key={value} value={value} className="h-9 cursor-pointer gap-2">
            <Icon className="h-4 w-4" aria-hidden="true" /> {label}
          </DropdownMenuRadioItem>
        ))}
      </DropdownMenuRadioGroup>
    </>
  );
};
