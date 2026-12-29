# 多阶段构建：编译环境与运行环境分离，最终镜像极小且不含 Go 工具链。
# 基础镜像须使用仍在安全维护期内的版本（Go / Alpine 旧版 EOL 后不再接收补丁）。
#
# 【v3.9.3 升级】原 golang:1.23-alpine（Go 1.23 已于 2025-08-12 EOL）与 alpine:3.20
# （2026-04-01 EOL）均已停止安全维护，镜像内的标准库与基础系统拿不到任何补丁。
# 现升级为 Go 1.27（当前受支持，最新 1.27.5）与 Alpine 3.24（支持至 2028-06-01）。
# go.mod 的 `go 1.26` 是最低版本声明，允许 1.26 / 1.27 两个受支持工具链构建。
FROM golang:1.27-alpine3.24 AS builder

# 版本信息由构建时注入，便于校内排障与升级核对。
ARG VERSION=dev
ARG COMMIT=none

WORKDIR /src

# 先复制 go.mod 以利用构建缓存；本项目纯标准库、零第三方依赖。
COPY go.mod ./
COPY *.go ./

# 静态编译（CGO_ENABLED=0），产物可在任意 Linux 基础镜像中运行。
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/mailcas .

# 运行阶段：alpine 极简镜像，非 root 运行。
FROM alpine:3.24

# ca-certificates 必须安装，否则 HTTPS 调用 CAS / 企业邮会报证书错误；
# tzdata 用于让日志时间显示为 Asia/Shanghai。
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 10001 mailcas

COPY --from=builder /out/mailcas /usr/local/bin/mailcas

USER mailcas
EXPOSE 8080

ENV TZ=Asia/Shanghai
ENTRYPOINT ["/usr/local/bin/mailcas"]
