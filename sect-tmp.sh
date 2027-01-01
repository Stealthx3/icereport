so=target/c-abi/release/libicereport.so
readelf -p .comment $so; readelf -SW $so | cut -c1-90; cc --version | head -n1; ld --version | head -n1
for s in $(readelf -SW $so | grep -oE '\] \.[a-zA-Z_.]+' | cut -c3-); do objcopy -O binary --only-section=$s --set-section-flags $s=alloc $so /tmp/s 2>/dev/null && echo "sec $s $(stat -c %s /tmp/s) $(sha256sum < /tmp/s | cut -c1-16)"; done
readelf -n $so | tail -5
objdump -d --no-show-raw-insn $so | grep -A12 "<_init>\|<_fini>\|<deregister_tm_clones>\|<frame_dummy>" | head -60
