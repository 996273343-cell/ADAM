#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// One-shot bootstrap probe: Terminus KRW, kpf layout derivation, sandbox
/// token issuance/consumption and a read-only walk of the process list.
/// Results are logged to the console and to Documents/jbprobe_status.txt.
void JBProbeRun(void);

NS_ASSUME_NONNULL_END
