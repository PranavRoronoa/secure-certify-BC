import { supabase, Session, User } from "@/integrations/supabase/client";

export type UserRole = "certificate_provider" | "student" | "interviewer" | "student_admin";

export interface AuthUser extends User {
  role?: UserRole;
}

export interface SignUpData {
  email: string;
  password: string;
  fullName: string;
  role: UserRole;
  studentUid?: string; // Required only for students
}

export const signUp = async (data: SignUpData) => {
  const redirectUrl = `${window.location.origin}/`;

  const { data: authData, error } = await supabase.auth.signUp({
    email: data.email,
    password: data.password,
    options: {
      emailRedirectTo: redirectUrl,
      data: {
        full_name: data.fullName,
        // Role and student UID must go in the sign-up body so the backend
        // creates the user, profile and role in a single transaction and
        // validates the UID against its own format rules. Creating them via
        // separate /api/query writes afterwards meant the account existed
        // before any role existed, and bypassed the server's UID validation.
        role: data.role,
        ...(data.role === "student" && data.studentUid
          ? { student_uid: data.studentUid }
          : {}),
      },
    },
  });

  if (error) return { error };
  if (!authData.user) return { error: new Error("Failed to create user") };

  return { data: authData, error: null };
};

export const signIn = async (email: string, password: string) => {
  const { data, error } = await supabase.auth.signInWithPassword({
    email,
    password,
  });

  return { data, error };
};

export const signInWithGoogle = async () => {
  const redirectUrl = `${window.location.origin}/auth/callback`;
  
  const { data, error } = await supabase.auth.signInWithOAuth({
    provider: "google",
    options: {
      redirectTo: redirectUrl,
    },
  });

  return { data, error };
};

export const signOut = async () => {
  const { error } = await supabase.auth.signOut();
  return { error };
};

export const getUserRole = async (userId: string): Promise<UserRole | null> => {
  const { data, error } = await supabase
    .from("user_roles")
    .select("role")
    .eq("user_id", userId)
    .single();

  if (error || !data) return null;
  return data.role as UserRole;
};

export const getSession = async (): Promise<Session | null> => {
  const { data } = await supabase.auth.getSession();
  return data.session;
};
