export interface User {
  id: string;
  username: string;
  globalName?: string;
  avatarUrl?: string;
}
export interface UserReaction {
  emoji: string;
  count: number;
  reacted: boolean;
  users?: readonly string[];
}

export interface FriendEvent {
  userId: string;
  channelId?: string;
}

export interface UserAPI {
  current(): User | undefined;
  get(id: string): Promise<User | undefined>;
  friends(): Promise<readonly User[]>;
  isFriend(id: string): Promise<boolean>;
  onFriendAdded(listener: (user: FriendEvent) => void): () => void;
  onFriendRemoved(listener: (user: FriendEvent) => void): () => void;
  onFriendTyping(listener: (user: FriendEvent) => void): () => void;
  reactions(messageId: string): Promise<readonly UserReaction[]>;
  react(messageId: string, emoji: string): Promise<void>;
  unreact(messageId: string, emoji: string): Promise<void>;
  hasReacted(messageId: string, emoji: string): Promise<boolean>;
}
