export interface Message {
  id: string;
  channelId: string;
  authorId: string;
  content: string;
  timestamp: number;
}
export interface MessagingAPI {
  send(channelId: string, content: string): Promise<Message>;
  get(messageId: string): Promise<Message | undefined>;
  onMessage(listener: (message: Message) => void): () => void;
  onChannel(channelId: string, listener: (message: Message) => void): () => void;
}
