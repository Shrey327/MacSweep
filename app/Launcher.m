#import <Cocoa/Cocoa.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

@interface Launcher : NSObject <NSApplicationDelegate>
@property(strong) NSTask *server;
@property(strong) NSFileHandle *log;
@property(copy) NSString *logPath;
@end

@implementation Launcher
- (void)showError:(NSString *)message {
    NSAlert *alert = [NSAlert new];
    alert.messageText = @"Mac Sweep couldn't start";
    alert.informativeText = message;
    [alert runModal];
}
- (NSTask *)newTask {
    NSBundle *bundle = NSBundle.mainBundle;
    NSTask *task = [NSTask new];
    task.executableURL = [NSURL fileURLWithPath:[bundle.privateFrameworksPath
        stringByAppendingPathComponent:@"Python.framework/Versions/3.14/bin/python3.14"]];
    task.arguments = @[@"-I", @"-B", [bundle.resourcePath stringByAppendingPathComponent:@"server.py"]];
    NSMutableDictionary *env = [NSProcessInfo.processInfo.environment mutableCopy];
    env[@"PATH"] = [@"/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin:" stringByAppendingString:env[@"PATH"] ?: @""];
    task.environment = env;
    task.standardOutput = self.log;
    task.standardError = self.log;
    task.standardInput = NSFileHandle.fileHandleWithNullDevice;
    return task;
}
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    NSString *home = NSProcessInfo.processInfo.environment[@"MACSWEEP_HOME"] ?: NSHomeDirectory();
    NSString *logs = [home stringByAppendingPathComponent:@"Library/Logs"];
    NSError *error = nil;
    if (![NSFileManager.defaultManager createDirectoryAtPath:logs withIntermediateDirectories:YES attributes:nil error:&error]) {
        [self showError:error.localizedDescription];
        [NSApp terminate:nil];
        return;
    }
    self.logPath = [logs stringByAppendingPathComponent:@"MacSweep.log"];
    int fd = open(self.logPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0) {
        [self showError:@"Cannot open Library/Logs/MacSweep.log. Check folder permissions."];
        [NSApp terminate:nil];
        return;
    }
    struct stat info;
    if (fstat(fd, &info) == 0 && info.st_size > 2 * 1024 * 1024) ftruncate(fd, 0);
    self.log = [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
    self.server = [self newTask];
    __weak Launcher *weakSelf = self;
    self.server.terminationHandler = ^(NSTask *task) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Launcher *owner = weakSelf;
            if (task.terminationStatus != 0) [owner showError:[@"See the startup details in " stringByAppendingString:owner.logPath]];
            [NSApp terminate:nil];
        });
    };
    if (![self.server launchAndReturnError:&error]) {
        [self showError:error.localizedDescription];
        self.server = nil;
        [NSApp terminate:nil];
    }
}
- (BOOL)applicationShouldHandleReopen:(NSApplication *)app hasVisibleWindows:(BOOL)visible {
    if (self.server.running) {
        NSError *error = nil;
        if (![[self newTask] launchAndReturnError:&error]) [self showError:error.localizedDescription];
    }
    return YES;
}
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)app {
    if (self.server.running) {
        [self showError:@"Use the power button in Mac Sweep after the scan or cleanup finishes."];
        return NSTerminateCancel;
    }
    return NSTerminateNow;
}
@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        Launcher *delegate = [Launcher new];
        app.delegate = delegate;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app run];
    }
    return 0;
}
