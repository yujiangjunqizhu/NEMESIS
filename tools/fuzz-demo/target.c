// 有意带内存破坏 bug 的演示目标 —— 用来验证「fuzzer → 崩溃 → 归因」闭环。
//
// bug 1（stack overflow）：copy_input() 的栈缓冲 64 字节，长度上限却按 256 校验。
// bug 2（OOB read）：parse_len() 读越过输入尾部。
//
// 标准 libFuzzer 入口（LLVMFuzzerTestOneInput），由容器里的 clang -fsanitize=fuzzer 编译。
// 这份源码只进执行器镜像做自检，不是被分析样本。

#include <stdint.h>
#include <stddef.h>
#include <string.h>

// volatile 全局：让编译器无法把「写过 buf」这件事优化掉。
// 教训来自第一次实测：-O1 下 copy_input 的返回值无人使用，整个含 bug 的函数被
// 死代码消除（objdump 里 LLVMFuzzerTestOneInput 只剩 5 条指令），fuzzer 永远
// 打不中。真实目标也可能被同样优化——目标源码要让数据流真正落地。
volatile int sink;

int copy_input(const uint8_t *data, size_t size) {
    char buf[64];
    if (size > 256) return 0;        // 上限写错：应为 64
    memcpy(buf, data, size);         // size 在 65..256 时栈溢出
    sink = buf[0] == 'N';
    return sink;
}

int parse_len(const uint8_t *data, size_t size) {
    if (size < 2) return -1;
    int n = data[0] * 256 + data[1];
    return n < size ? n : -1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    if (data[0] == 'N') copy_input(data + 1, size - 1);
    if (parse_len(data, size) == -1) sink = -2;
    return 0;
}
