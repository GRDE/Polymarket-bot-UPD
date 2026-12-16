import { useState, useEffect, useCallback, useRef } from 'react';
import type { BotState, BotConfig, LogEntry, DashboardData } from '../types';

interface WebSocketMessage {
  type: 'state' | 'log' | 'config' | 'full' | 'error';
  payload: unknown;
}

// Connect to same host:port when served by bot, or port 3001 for dev.
// Protocol-aware (wss:// over HTTPS, ws:// over HTTP). Authentication uses the
// HttpOnly session cookie automatically sent during the WebSocket handshake.
const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
const wsBase = window.location.port === '5173'
  ? `${wsProto}//${window.location.hostname}:3001`
  : `${wsProto}//${window.location.host}`;
const MAX_LOGS = 200;

export function useWebSocket(enabled: boolean = true) {
  const [state, setState] = useState<BotState | null>(null);
  const [config, setConfig] = useState<BotConfig | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [commandError, setCommandError] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<number | null>(null);

  const connect = useCallback(() => {
    if (!enabled) return;
    if (wsRef.current?.readyState === WebSocket.OPEN) return;

    try {
      const ws = new WebSocket(wsBase);

      ws.onopen = () => {
        console.log('[Dashboard] Connected to bot');
        setConnected(true);
        setError(null);
      };

      ws.onmessage = (event) => {
        try {
          const message: WebSocketMessage = JSON.parse(event.data);

          switch (message.type) {
            case 'full': {
              const data = message.payload as DashboardData;
              if (data.state) setState(data.state);
              if (data.config) setConfig(data.config);
              if (data.logs) setLogs(data.logs.slice(0, MAX_LOGS));
              break;
            }
            case 'state':
              setState(message.payload as BotState);
              break;
            case 'config':
              setConfig(message.payload as BotConfig);
              break;
            case 'log':
              setLogs((prev) => {
                const newLogs = [message.payload as LogEntry, ...prev];
                return newLogs.slice(0, MAX_LOGS);
              });
              break;
            case 'error':
              setCommandError(String(message.payload || 'Command rejected'));
              window.setTimeout(() => setCommandError(null), 5000);
              break;
          }
        } catch (e) {
          console.error('[Dashboard] Failed to parse message:', e);
        }
      };

      ws.onclose = () => {
        setConnected(false);
        wsRef.current = null;

        if (enabled) {
          reconnectTimeoutRef.current = window.setTimeout(() => {
            connect();
          }, 3000);
        }
      };

      ws.onerror = () => {
        setError('Connection failed. Is the bot running?');
        setConnected(false);
      };

      wsRef.current = ws;
    } catch (e) {
      setError(`Failed to connect: ${e}`);
    }
  }, [enabled]);

  useEffect(() => {
    if (!enabled) {
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      setConnected(false);
      return;
    }

    connect();

    return () => {
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
      }
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, [connect, enabled]);

  const sendCommand = (command: string, payload: unknown): boolean => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ type: 'command', command, payload }));
      setCommandError(null);
      return true;
    }
    console.error('[Dashboard] Cannot send command, WebSocket not connected');
    setCommandError(`"${command}" was NOT sent — dashboard is not connected to the bot`);
    window.setTimeout(() => setCommandError(null), 5000);
    return false;
  };

  return { state, config, logs, connected, error, commandError, sendCommand };
}
