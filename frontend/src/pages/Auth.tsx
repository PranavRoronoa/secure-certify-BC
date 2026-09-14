import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { signIn, signUp, signInWithGoogle, UserRole } from "@/lib/auth";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { ShieldCheck, Loader2, QrCode, Fingerprint } from "lucide-react";
import { Brand, BrandMark } from "@/components/Brand";
import { z } from "zod";

const signUpSchema = z.object({
  email: z.string().email("Invalid email address"),
  password: z.string().min(8, "Password must be at least 8 characters"),
  fullName: z.string().min(2, "Full name is required"),
  role: z.enum(["certificate_provider", "student", "interviewer"]),
  studentUid: z.string().optional(),
});

const signInSchema = z.object({
  email: z.string().email("Invalid email address"),
  password: z.string().min(1, "Password is required"),
});

// One line per selectable sign-up role, so a first-time visitor isn't asked
// to pick the role that gates their whole account from a bare label alone.
// Admin is deliberately not offered here — that role is assigned later by an
// existing admin, unchanged by this.
const ROLE_DESCRIPTIONS: Record<string, string> = {
  certificate_provider: "Issue and manage certificates for students.",
  student: "View your certificates and control who can access them.",
  interviewer: "Verify certificates and check their integrity.",
};

const Auth = () => {
  const navigate = useNavigate();
  const { toast } = useToast();
  const { user, loading: authLoading } = useAuth();
  const [loading, setLoading] = useState(false);
  const [signUpData, setSignUpData] = useState({
    email: "",
    password: "",
    fullName: "",
    role: "" as UserRole | "",
    studentUid: "",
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

  const handleSignUp = async (e: React.FormEvent) => {
    e.preventDefault();
    
    try {
      const validated = signUpSchema.parse(signUpData);
      
      // Validate student UID if role is student
      if (validated.role === "student" && !validated.studentUid) {
        toast({ title: "Error", description: "Student UID is required for students", variant: "destructive" });
        return;
      }

      setLoading(true);
      const { error } = await signUp({
        email: validated.email,
        password: validated.password,
        fullName: validated.fullName,
        role: validated.role,
        studentUid: validated.studentUid,
      });

      if (error) {
        if (error.message.includes("already registered")) {
          toast({ title: "Error", description: "Email already registered. Please sign in instead.", variant: "destructive" });
        } else {
          toast({ title: "Error", description: getErrorMessage(error, "Could not create your account"), variant: "destructive" });
        }
      } else {
        toast({ title: "Success", description: "Account created. You're now signed in." });
        setSignUpData({ email: "", password: "", fullName: "", role: "", studentUid: "" });
      }
    } catch (error) {
      if (error instanceof z.ZodError) {
        error.errors.forEach((err) => toast({ title: "Error", description: err.message, variant: "destructive" }));
      } else {
        toast({ title: "Error", description: "An error occurred during sign up", variant: "destructive" });
      }
    } finally {
      setLoading(false);
    }
  };

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    
    try {
      const validated = signInSchema.parse(signInData);
      
      setLoading(true);
      const { error } = await signIn(validated.email, validated.password);

      if (error) {
        if (error.message.includes("Invalid login credentials")) {
          toast({ title: "Error", description: "Invalid email or password", variant: "destructive" });
        } else {
          toast({ title: "Error", description: getErrorMessage(error, "Could not sign you in"), variant: "destructive" });
        }
      } else {
        toast({ title: "Success", description: "Signed in successfully!" });
        navigate("/dashboard");
      }
    } catch (error) {
      if (error instanceof z.ZodError) {
        error.errors.forEach((err) => toast({ title: "Error", description: err.message, variant: "destructive" }));
      } else {
        toast({ title: "Error", description: "An error occurred during sign in", variant: "destructive" });
      }
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setLoading(true);
    try {
      const { error } = await signInWithGoogle();
      if (error) {
        toast({
          title: "Error",
          description: getErrorMessage(error, "Google sign-in is unavailable"),
          variant: "destructive",
        });
      }
    } finally {
      // Always release the form: previously a success path (or a throw) could
      // leave every button on the sign-in card permanently disabled.
      setLoading(false);
    }
  };

  if (authLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
      </div>
    );
  }

  return (
    <div className="min-h-screen grid lg:grid-cols-2">
      {/* Brand panel — the seal side of the split. Offers the "why" so a
          first-time visitor signs up with context, not just a form. */}
      <div className="gradient-hero relative hidden overflow-hidden lg:flex lg:flex-col lg:justify-between lg:p-10">
        <div className="bg-grid absolute inset-0 opacity-25" aria-hidden />
        <div className="relative">
          <Brand inverse />
        </div>

        <div className="relative max-w-md">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-white/10 text-primary-foreground">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h2 className="mt-5 font-display text-3xl font-semibold leading-tight tracking-tight text-primary-foreground">
            Your credentials,
            <br />
            on an honest record.
          </h2>
          <p className="mt-3 text-primary-foreground/70">
            Issue, share and verify certificates that hold up to scrutiny — because
            the record itself is scannable by anyone, no account needed.
          </p>

          <ul className="mt-8 space-y-3.5">
            {[
              ["QR-auditable", "Any certificate checks out in seconds"],
              ["SHA-256 fingerprints", "Tamper-evident promises, kept"],
              ["Role-scoped access", "Share only what you choose"],
            ].map(([tag, body]) => (
              <li key={tag} className="flex items-start gap-3">
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-seal" />
                <span className="text-sm text-primary-foreground/80">
                  <span className="font-mono text-xs font-semibold uppercase tracking-wider text-primary-foreground">
                    {tag}
                  </span>
                  <span className="text-primary-foreground/60"> — {body}</span>
                </span>
              </li>
            ))}
          </ul>

          {/* A miniature certificate as the panel's signature. */}
          <div className="relative mt-10 inline-block -rotate-2 rounded-lg border border-primary-foreground/15 bg-white/95 p-5 pr-8 shadow-strong">
            <div className="absolute -right-2.5 -top-2.5">
              <BrandMark className="h-9 w-9 rounded-full" />
            </div>
            <p className="pr-4 font-display text-sm font-semibold text-foreground">
              Bachelor of Science in Computer Science
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              Ada Okafor · <span className="font-mono">SC-2024-00871</span>
            </p>
            <div className="mt-3 flex items-center gap-2 border-t border-dashed border-border/70 pt-3">
              <Fingerprint className="h-3.5 w-3.5 text-secondary" />
              <span className="font-mono text-[10px] text-muted-foreground">sha256 valid</span>
              <QrCode className="ml-auto h-4 w-4 text-secondary" />
            </div>
          </div>
        </div>
      </div>

      {/* Form panel — paper side with the card sitting on the warm background. */}
      <div className="relative flex min-h-screen items-center justify-center bg-background p-4">
        <div className="bg-rule absolute inset-0 opacity-50 [mask-image:linear-gradient(to_bottom,black,transparent_40%)]" aria-hidden />
        <Card className="relative w-full max-w-md border-border/70 shadow-strong">
          <CardHeader className="space-y-1 text-center">
            <div className="mb-4 flex justify-center lg:hidden">
              <BrandMark />
            </div>
            <CardTitle className="font-display text-2xl font-semibold tracking-tight">
              Certificate Verification Platform
            </CardTitle>
            <CardDescription>Sign in to your registry, or open an account.</CardDescription>
          </CardHeader>
        <CardContent>
          <Tabs defaultValue="signin" className="w-full">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="signin">Sign In</TabsTrigger>
              <TabsTrigger value="signup">Sign Up</TabsTrigger>
            </TabsList>
            
            <TabsContent value="signin">
              <form onSubmit={handleSignIn} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="signin-email">Email</Label>
                  <Input
                    id="signin-email"
                    type="email"
                    placeholder="name@example.com"
                    value={signInData.email}
                    onChange={(e) => setSignInData({ ...signInData, email: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="signin-password">Password</Label>
                  <Input
                    id="signin-password"
                    type="password"
                    value={signInData.password}
                    onChange={(e) => setSignInData({ ...signInData, password: e.target.value })}
                    required
                  />
                </div>
                <Button type="submit" className="w-full" disabled={loading}>
                  {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : "Sign In"}
                </Button>
              </form>
            </TabsContent>
            
            <TabsContent value="signup">
              <form onSubmit={handleSignUp} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="fullname">Full Name</Label>
                  <Input
                    id="fullname"
                    type="text"
                    placeholder="John Doe"
                    value={signUpData.fullName}
                    onChange={(e) => setSignUpData({ ...signUpData, fullName: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="email">Email</Label>
                  <Input
                    id="email"
                    type="email"
                    placeholder="name@example.com"
                    value={signUpData.email}
                    onChange={(e) => setSignUpData({ ...signUpData, email: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="password">Password</Label>
                  <Input
                    id="password"
                    type="password"
                    placeholder="Minimum 8 characters"
                    value={signUpData.password}
                    onChange={(e) => setSignUpData({ ...signUpData, password: e.target.value })}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="role">Role</Label>
                  <Select
                    value={signUpData.role}
                    onValueChange={(value) => setSignUpData({ ...signUpData, role: value as UserRole })}
                    required
                  >
                    <SelectTrigger>
                      <SelectValue placeholder="Select your role" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="certificate_provider">Certificate Provider</SelectItem>
                      <SelectItem value="student">Student</SelectItem>
                      <SelectItem value="interviewer">Interviewer</SelectItem>
                    </SelectContent>
                  </Select>
                  {signUpData.role && (
                    <p className="text-xs text-muted-foreground">
                      {ROLE_DESCRIPTIONS[signUpData.role]}
                    </p>
                  )}
                </div>
                {signUpData.role === "student" && (
                  <div className="space-y-2">
                    <Label htmlFor="studentUid">Student UID</Label>
                    <Input
                      id="studentUid"
                      type="text"
                      placeholder="Enter your unique student ID"
                      value={signUpData.studentUid}
                      onChange={(e) => setSignUpData({ ...signUpData, studentUid: e.target.value })}
                      required
                    />
                  </div>
                )}
                <Button type="submit" className="w-full" disabled={loading}>
                  {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : "Create Account"}
                </Button>
              </form>
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>
    </div>
    </div>
  );
};

export default Auth;
