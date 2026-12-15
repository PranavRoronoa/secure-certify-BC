import { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Loader2 } from "lucide-react";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";

const RequestAccess = () => {
  const { user } = useAuth();
  const { toast } = useToast();
  // Student search can hand the UID over, so it is not retyped.
  const location = useLocation();
  const [studentUid, setStudentUid] = useState<string>((location.state as { studentUid?: string } | null)?.studentUid ?? "");
  const [loading, setLoading] = useState(false);

  const handleRequestAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!studentUid.trim()) {
      toast({ title: "Error", description: "Please enter a student UID", variant: "destructive" });
      return;
    }
    setLoading(true);
    try {
      const { data: studentMatches, error: profileError } = await supabase
        .from("profiles")
        .select("id")
        .eq("student_uid", studentUid.trim());
      if (profileError) throw profileError;
      const matches = Array.isArray(studentMatches) ? studentMatches : [];
      if (matches.length > 1) {
        toast({ title: "Error", description: "More than one profile is registered with this student UID, so this action cannot be completed safely. Please contact an administrator.", variant: "destructive" });
        setLoading(false);
        return;
      }
      const studentProfile = matches[0];
      if (!studentProfile) {
        toast({ title: "Error", description: "Student not found with this UID", variant: "destructive" });
        setLoading(false);
        return;
      }
      const { data: existingRequest, error: checkError } = await supabase
        .from("access_requests")
        .select("id, status")
        .eq("interviewer_id", user?.id)
        .eq("student_id", studentProfile.id)
        // Only an unanswered request blocks a new one, as on the server.
        .eq("status", "pending")
        .maybeSingle();
      if (checkError) throw checkError;
      if (existingRequest) {
        toast({ title: "Info", description: `You already have a ${existingRequest.status} request for this student` });
        setLoading(false);
        return;
      }
      const { error: insertError } = await supabase.from("access_requests").insert({
        interviewer_id: user?.id,
        student_id: studentProfile.id,
        student_uid: studentUid.trim(),
        status: "pending",
      });
      if (insertError) throw insertError;
      toast({ title: "Success", description: "Access request sent successfully" });
      setStudentUid("");
    } catch (error: any) {
      console.error("Error creating access request:", error);
      toast({ title: "Error", description: getErrorMessage(error, "Failed to send access request"), variant: "destructive" });
    } finally {
      setLoading(false);
    }
  };

  return (
    <DashboardLayout>
      <PageContainer className="max-w-3xl">
        <PageHeader title="Request certificate access" description="Ask a student to share their certificates with you." />
        <form onSubmit={handleRequestAccess} className="sheet-surface p-5 sm:p-7">
          <Label htmlFor="studentUid" className="text-base font-bold">
            Student UID
          </Label>
          <div className="mt-2 flex flex-col gap-2 sm:flex-row">
            <Input id="studentUid" placeholder="For example 52295324" value={studentUid} onChange={(e) => setStudentUid(e.target.value)} disabled={loading} autoComplete="off" className="h-12 flex-1 font-mono text-lg md:text-lg" />
            <Button type="submit" size="lg" disabled={loading} className="h-12">
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading ? "Sending request…" : "Send access request"}
            </Button>
          </div>
          <p className="field-label mt-3">
            Don’t have it?{" "}
            <Link to="/dashboard/users" className="font-semibold text-primary underline underline-offset-4">
              Search for the student
            </Link>{" "}
            by name or email.
          </p>
        </form>
        <ol className="mt-8 grid gap-6 sm:grid-cols-3">
          {[
            ["You send the request", "It appears in the student’s Sharing page as pending."],
            ["The student decides", "They choose which certificates you may see, or decline."],
            ["You check them", "Approved certificates appear under Shared certificates."],
          ].map(([title, body], i) => (
            <li key={title}>
              <span className="flex h-8 w-8 items-center justify-center rounded-full bg-primary text-sm font-bold text-primary-foreground">{i + 1}</span>
              <p className="mt-3 font-bold">{title}</p>
              <p className="mt-1 text-sm text-muted-foreground">{body}</p>
            </li>
          ))}
        </ol>
      </PageContainer>
    </DashboardLayout>
  );
};

export default RequestAccess;
