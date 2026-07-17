import { Toaster as Sonner } from "sonner"
import { useTheme } from "@/contexts/ThemeContext"

type ToasterProps = React.ComponentProps<typeof Sonner>

// EBS-153: this used to import useTheme from next-themes, which is never
// provided anywhere in the app, so the Toaster was pinned to theme="system"
// and ignored the real theme. It now reads ThemeContext, and next-themes is
// dropped as a dependency.
const Toaster = ({ ...props }: ToasterProps) => {
  const { themeConfig } = useTheme()
  const mode: ToasterProps["theme"] =
    themeConfig?.category === "light" ? "light" : "dark"

  return (
    <Sonner
      theme={mode}
      className="toaster group"
      toastOptions={{
        classNames: {
          toast:
            "group toast group-[.toaster]:bg-background group-[.toaster]:text-foreground group-[.toaster]:border-border group-[.toaster]:shadow-lg",
          description: "group-[.toast]:text-muted-foreground",
          actionButton:
            "group-[.toast]:bg-primary group-[.toast]:text-primary-foreground",
          cancelButton:
            "group-[.toast]:bg-muted group-[.toast]:text-muted-foreground",
        },
      }}
      {...props}
    />
  )
}

export { Toaster }
