# ==============================================================================
# Production Dockerfile for Cyber Threat Detection System (Frontend)
# Optimized: Serves pre-built Flutter web assets using lightweight Nginx
# ==============================================================================

FROM nginx:alpine

# Copy pre-compiled web assets from host build folder to Nginx HTML root
COPY build/web /usr/share/nginx/html

# Replace default Nginx configuration with custom routing block
COPY nginx.conf /etc/nginx/conf.d/default.conf

# Expose Nginx serving port
EXPOSE 5000

# Container liveness check
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD nc -z localhost 5000 || exit 1

# Start Nginx server in foreground
CMD ["nginx", "-g", "daemon off;"]
