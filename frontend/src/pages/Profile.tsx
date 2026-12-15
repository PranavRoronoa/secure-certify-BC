import { useState, useEffect } from "react";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { Copy, Check, Loader2 } from "lucide-react";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { Rosette } from "@/components/record/Rosette";
import { ROLE_NAMES } from "@/components/shell/navigation";

const Profile = () => {
  const { user, userRole } = useAuth();
  const { toast } = useToast();
  const [loading, setLoading] = useState(false);
  const [fullName, setFullName] = useState("");
  const [studentUid, setStudentUid] = useState("");
  const [email, setEmail] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (user) {
      fetchProfile();
    }
  }, [user]);

  const fetchProfile = async () => {
    if (!user) return;
    try {
      const { data, error } = await supabase.from("profiles").select("*").eq("id", user.id).single();
      if (error) throw error;
      setFullName(data.full_name || "");
      setStudentUid(data.student_uid || "");
      setEmail(data.email || "");
    } catch (error: any) {
      console.error("Error fetching profile:", error);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setLoading(true);
    try {
      const { error } = await supabase.from("profiles").update({ full_name: fullName }).eq("id", user.id);
      if (error) throw error;
      toast({ title: "Success", description: "Profile updated successfully" });
    } catch (error: any) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to update your profile"), variant: "destructive" });
    } finally {
      setLoading(false);
    }
  };

  const copyUid = async () => {
    if (!studentUid) return;
    try {
      await navigator.clipboard.writeText(studentUid);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast({ title: "Could not copy", description: "Copy the student UID manually.", variant: "destructive" });
    }
  };

  return (
    <DashboardLayout>
      <PageContainer className="max-w-4xl">
        <PageHeader title="Profile" description="Your name and the identifiers others use to find you." />
        <div className="grid items-start gap-5 md:grid-cols-[18rem_1fr]">
          <section aria-label="Your pass" className="sheet-surface overflow-hidden">
            <div className="on-spine flex flex-col items-center px-5 py-7 text-center">
              <Rosette seed={user?.id ?? "account"} className="h-28 w-28" settle />
              <p className="mt-4 break-words text-xl font-extrabold">{fullName || "Your name"}</p>
              <p className="text-sm text-spine-muted">{(userRole && ROLE_NAMES[userRole]) || "Account"}</p>
            </div>
            {userRole === "student" && (
              <div className="space-y-2 p-5">
                <Label htmlFor="studentUid">Student UID</Label>
                <div className="flex gap-2">
                  <Input id="studentUid" value={studentUid} readOnly className="bg-muted font-mono text-lg md:text-lg" />
                  {studentUid && (
                    <Button type="button" variant="outline" size="icon" className="h-11 w-11 shrink-0" onClick={copyUid} aria-label="Copy student UID" title="Copy student UID">
                      {copied ? <Check className="h-4 w-4 text-success" /> : <Copy className="h-4 w-4" />}
                    </Button>
                  )}
                </div>
                <p className="field-label">
                  {studentUid
                    ? "Issued automatically when your account was created, and permanent. Certificate providers use it to issue certificates to you, so it cannot be changed or regenerated."
                    : "No student UID has been issued to this account yet. Contact an administrator: a certificate cannot be issued to a student without one."}
                </p>
              </div>
            )}
          </section>

          <form onSubmit={handleSubmit} className="sheet-surface space-y-5 p-5 sm:p-7">
            <div className="space-y-2">
              <Label htmlFor="fullName">Full name</Label>
              <Input id="fullName" value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Enter your full name" autoComplete="name" required />
            </div>
            <div className="space-y-2">
              <Label htmlFor="email">Email</Label>
              <Input id="email" value={email} disabled className="bg-muted" />
              <p className="field-label">Email cannot be changed</p>
            </div>
            <Button type="submit" size="lg" disabled={loading}>
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading ? "Saving…" : "Save changes"}
            </Button>
          </form>
        </div>
      </PageContainer>
    </DashboardLayout>
  );
};

export default Profile;
