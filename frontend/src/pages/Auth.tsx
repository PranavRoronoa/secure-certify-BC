import { useState, useEffect } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { signIn, signUp, UserRole } from "@/lib/auth";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { Eye, EyeOff, Loader2 } from "lucide-react";
import PublicLayout from "@/components/shell/PublicLayout";
import { cn } from "@/lib/utils";
import { z } from "zod";

const signUpSchema = z.object({
  email: z.string().email("Invalid email address"),
  password: z.string().min(8, "Password must be at least 8 characters"),
  fullName: z.string().min(2, "Full name is required"),
  role: z.enum(["certificate_provider", "student", "interviewer"], {
    errorMap: () => ({ message: "Choose how you will use SecureCertify" }),
  }),
});

const signInSchema = z.object({
  email: z.string().email("Invalid email address"),
  password: z.string().min(1, "Password is required"),
});

const ROLE_OPTIONS: { value: Exclude<UserRole, "student_admin">; label: string; description: string }[] = [
  { value: "student", label: "Student", description: "View your certificates and control who can access them." },
  { value: "certificate_provider", label: "Certificate provider", description: "Issue and manage certificates for students." },
  { value: "interviewer", label: "Interviewer", description: "Verify certificates and check their integrity." },
];

type FieldErrors = Record<string, string>;

const FieldError = ({ id, message }: { id: string; message?: string }) =>
  message ? (
    <p id={id} className="text-[0.8125rem] font-medium text-destructive" role="alert">
      {message}
    </p>
  ) : null;

const PasswordInput = ({
  id,
  value,
  onChange,
  placeholder,
  error,
  autoComplete,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  error?: string;
  autoComplete: string;
}) => {
  const [visible, setVisible] = useState(false);
  return (
    <div className="relative">
      <Input
        id={id}
        type={visible ? "text" : "password"}
        placeholder={placeholder}
        autoComplete={autoComplete}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={!!error}
        aria-describedby={error ? `${id}-error` : undefined}
        className={cn("pr-12", error && "border-destructive")}
        required
      />
      <button
        type="button"
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? "Hide password" : "Show password"}
        aria-pressed={visible}
        className="absolute right-1.5 top-1/2 -translate-y-1/2 flex h-8 w-8 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground transition-colors"
      >
        {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
      </button>
    </div>
  );
};

const Auth = () => {
  const navigate = useNavigate();
  const { toast } = useToast();
  const { user, loading: authLoading } = useAuth();
  const [loading, setLoading] = useState(false);
  const [searchParams] = useSearchParams();
  const [mode, setMode] = useState<"signin" | "signup">(searchParams.get("mode") === "signup" ? "signup" : "signin");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [signUpData, setSignUpData] = useState({
    email: "",
    password: "",
    fullName: "",
    role: "" as UserRole | "",
  });
  const [signInData, setSignInData] = useState({
    email: "",
    password: "",
  });

  useEffect(() => {
    if (!authLoading && user) {
      navigate("/dashboard");
    }
  }, [user, authLoading, navigate]);

  const toFieldErrors = (error: z.ZodError): FieldErrors => {
    const out: FieldErrors = {};
    error.errors.forEach((err) => {
      const key = String(err.path[0] ?? "form");
      if (!out[key]) out[key] = err.message;
    });
    return out;
  };

  const handleSignUp = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrors({});

    try {
      const validated = signUpSchema.parse(signUpData);

      setLoading(true);
      const { error } = await signUp({
        email: validated.email,
        password: validated.password,
        fullName: validated.fullName,
        role: validated.role,
      });

      if (error) {
        if (error.message.includes("already registered")) {
          toast({ title: "Email already registered", description: "Sign in instead, or use a different email.", variant: "destructive" });
        } else {
          toast({ title: "Could not create your account", description: getErrorMessage(error, "Could not create your account"), variant: "destructive" });
        }
      } else {
        toast({ title: "Account created", description: "You’re now signed in." });
        setSignUpData({ email: "", password: "", fullName: "", role: "" });
      }
    } catch (error) {
      if (error instanceof z.ZodError) {
        setErrors(toFieldErrors(error));
      } else {
        toast({ title: "Something went wrong", description: "An error occurred during sign up. Try again.", variant: "destructive" });
      }
    } finally {
      setLoading(false);
    }
  };

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrors({});

    try {
      const validated = signInSchema.parse(signInData);

      setLoading(true);
      const { error } = await signIn(validated.email, validated.password);

      if (error) {
        if (error.message.includes("Invalid login credentials")) {
          toast({ title: "Sign-in failed", description: "Invalid email or password.", variant: "destructive" });
        } else {
          toast({ title: "Sign-in failed", description: getErrorMessage(error, "Could not sign you in"), variant: "destructive" });
        }
      } else {
        toast({ title: "Signed in", description: "Welcome back." });
        navigate("/dashboard");
      }
    } catch (error) {
      if (error instanceof z.ZodError) {
        setErrors(toFieldErrors(error));
      } else {
        toast({ title: "Something went wrong", description: "An error occurred during sign in. Try again.", variant: "destructive" });
      }
    } finally {
      setLoading(false);
    }
  };

  if (authLoading) {
    return (
      <div role="status" aria-label="Loading" className="flex min-h-screen items-center justify-center bg-background">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
      </div>
    );
  }

  return (
    <PublicLayout>
      <div className="mx-auto grid max-w-[1100px] gap-10 px-4 py-8 sm:px-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,30rem)] lg:gap-16 lg:py-16">
        <section className="lg:order-2">
          <Tabs
            value={mode}
            onValueChange={(v) => {
              setMode(v as "signin" | "signup");
              setErrors({});
            }}
            className="sheet-surface p-5 sm:p-7"
          >
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="signin">Sign in</TabsTrigger>
              <TabsTrigger value="signup">Create account</TabsTrigger>
            </TabsList>

            <TabsContent value="signin" className="mt-6">
              <form onSubmit={handleSignIn} className="space-y-5" noValidate>
                <div className="space-y-2">
                  <Label htmlFor="signin-email">Email</Label>
                  <Input
                    id="signin-email"
                    type="email"
                    autoComplete="email"
                    placeholder="name@example.com"
                    value={signInData.email}
                    onChange={(e) => setSignInData({ ...signInData, email: e.target.value })}
                    aria-invalid={!!errors.email}
                    aria-describedby={errors.email ? "signin-email-error" : undefined}
                    className={cn(errors.email && "border-destructive")}
                    required
                  />
                  <FieldError id="signin-email-error" message={errors.email} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="signin-password">Password</Label>
                  <PasswordInput
                    id="signin-password"
                    autoComplete="current-password"
                    value={signInData.password}
                    onChange={(v) => setSignInData({ ...signInData, password: v })}
                    error={errors.password}
                  />
                  <FieldError id="signin-password-error" message={errors.password} />
                </div>
                <Button type="submit" size="lg" className="h-12 w-full text-base" disabled={loading}>
                  {loading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin mr-2" /> Signing in…
                    </>
                  ) : (
                    "Sign in"
                  )}
                </Button>
              </form>
            </TabsContent>

            <TabsContent value="signup" className="mt-6">
              <form onSubmit={handleSignUp} className="space-y-5" noValidate>
                <fieldset className="space-y-2">
                  <legend id="role-legend" className="text-sm font-semibold">
                    I will use SecureCertify as
                  </legend>
                  <RadioGroup
                    aria-labelledby="role-legend"
                    value={signUpData.role}
                    onValueChange={(value) => setSignUpData({ ...signUpData, role: value as UserRole })}
                    className="grid gap-2 pt-1"
                  >
                    {ROLE_OPTIONS.map((opt) => {
                      const selected = signUpData.role === opt.value;
                      return (
                        <Label
                          key={opt.value}
                          htmlFor={`role-${opt.value}`}
                          className={cn(
                            "flex cursor-pointer items-start gap-3 rounded-xl border p-3 leading-snug transition-colors",
                            selected ? "border-primary bg-accent" : "border-border hover:border-input",
                          )}
                        >
                          <RadioGroupItem id={`role-${opt.value}`} value={opt.value} className="mt-0.5" />
                          <span>
                            <span className="block text-sm font-bold">{opt.label}</span>
                            <span className="mt-0.5 block text-[0.8125rem] font-normal text-muted-foreground">{opt.description}</span>
                          </span>
                        </Label>
                      );
                    })}
                  </RadioGroup>
                  <FieldError id="role-error" message={errors.role} />
                </fieldset>

                <div className="space-y-2">
                  <Label htmlFor="fullname">Full name</Label>
                  <Input
                    id="fullname"
                    type="text"
                    autoComplete="name"
                    placeholder="Ada Okafor"
                    value={signUpData.fullName}
                    onChange={(e) => setSignUpData({ ...signUpData, fullName: e.target.value })}
                    aria-invalid={!!errors.fullName}
                    aria-describedby={errors.fullName ? "fullname-error" : undefined}
                    className={cn(errors.fullName && "border-destructive")}
                    required
                  />
                  <FieldError id="fullname-error" message={errors.fullName} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="email">Email</Label>
                  <Input
                    id="email"
                    type="email"
                    autoComplete="email"
                    placeholder="name@example.com"
                    value={signUpData.email}
                    onChange={(e) => setSignUpData({ ...signUpData, email: e.target.value })}
                    aria-invalid={!!errors.email}
                    aria-describedby={errors.email ? "email-error" : undefined}
                    className={cn(errors.email && "border-destructive")}
                    required
                  />
                  <FieldError id="email-error" message={errors.email} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="password">Password</Label>
                  <PasswordInput
                    id="password"
                    autoComplete="new-password"
                    placeholder="At least 8 characters"
                    value={signUpData.password}
                    onChange={(v) => setSignUpData({ ...signUpData, password: v })}
                    error={errors.password}
                  />
                  <FieldError id="password-error" message={errors.password} />
                </div>

                <Button type="submit" size="lg" className="h-12 w-full text-base" disabled={loading}>
                  {loading ? (
                    <>
                      <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Creating account…
                    </>
                  ) : (
                    "Create account"
                  )}
                </Button>
              </form>
            </TabsContent>
          </Tabs>
        </section>

        <section className="lg:order-1 lg:pt-4">
          <h1 className="text-[2.25rem] font-extrabold leading-[1.08] tracking-[-0.025em] sm:text-[3rem]">
            {mode === "signin" ? "Sign in to your register" : "Create your account"}
          </h1>
          <p className="mt-3 max-w-md text-lg text-muted-foreground">
            {mode === "signin" ? "Use the email you registered with." : "It takes a minute. You can change your name later."}
          </p>
          <ul className="mt-8 max-w-md space-y-4">
            {[
              ["Fingerprinted at issue", "A SHA-256 fingerprint is taken the moment a certificate is uploaded."],
              ["Checkable by anyone", "Scan the QR code. No account, and the file itself is never exposed."],
              ["Shared on your terms", "Students choose who sees what, and can withdraw access at any time."],
            ].map(([title, body]) => (
              <li key={title}>
                <p className="font-bold">{title}</p>
                <p className="text-sm leading-relaxed text-muted-foreground">{body}</p>
              </li>
            ))}
          </ul>
          <p className="mt-8 text-sm text-muted-foreground">
            Only checking a certificate?{" "}
            <Link to="/dashboard/verify" className="font-semibold text-primary underline underline-offset-4">
              Verify without an account
            </Link>
            .
          </p>
        </section>
      </div>
    </PublicLayout>
  );
};

export default Auth;
