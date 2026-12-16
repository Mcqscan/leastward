// Extra buttons for the code blocks inside a provider, shown before the
// copy and word-wrap buttons (src/theme/CodeBlock/Buttons); other code blocks
// get none. A text copy button to put there.

import {createContext, useEffect, useRef, useState, type ReactNode} from 'react';

import styles from './CodeBlockExtraButtons.module.css';

export const CodeBlockExtraButtonsContext = createContext<ReactNode>(null);

// Copies `text`, its label replaced by "copied" for a second; styled for a
// code block's buttons unless given a class.
export function CopyTextButton({
  text,
  label,
  title,
  className,
}: {
  text: string;
  label: string;
  title: string;
  className?: string;
}): ReactNode {
  const [isCopied, setIsCopied] = useState(false);
  const timeout = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(timeout.current), []);

  function copy(): void {
    navigator.clipboard.writeText(text).then(() => {
      setIsCopied(true);
      window.clearTimeout(timeout.current);
      timeout.current = window.setTimeout(() => setIsCopied(false), 1000);
    });
  }

  return (
    <button
      type="button"
      className={className ?? `clean-btn ${styles.textButton}`}
      title={title}
      aria-label={title}
      onClick={copy}>
      {isCopied ? 'copied' : label}
    </button>
  );
}
