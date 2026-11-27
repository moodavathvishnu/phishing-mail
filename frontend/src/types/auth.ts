export interface AuthUser {
  id: string;
  email: string;
  name: string;
  avatar_url?: string;
  is_gmail_connected?: boolean;
}
